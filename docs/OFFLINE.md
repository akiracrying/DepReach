# Install DepReach on a disconnected runner

Prepare the bundle on a trusted machine matching the intended runner.
Use a trusted CPython 3.10–3.12 installation with `venv` and `ensurepip`.
Keep the builder, receipt and installation outside the application checkout.
The example uses a POSIX shell and a single verified development wheel in
`dist`. It assumes the same wheel is installed in the builder environment.

## Prepare once with index access

```bash
wheel="$(realpath dist/*.whl)"
python -I -m pip download --only-binary=:all: --dest wheels "$wheel[node]"
python -I -m scripts.offline_bundle --node --wheelhouse wheels \
  --output portable > receipt.json
```

`pip download` is the only step here that needs package index access.
See the [pip download reference](https://pip.pypa.io/en/stable/cli/pip_download/).
For an inventory-only environment omit both `[node]` and `--node`.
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
