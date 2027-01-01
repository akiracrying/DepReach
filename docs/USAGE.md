# Local scans and the Python API

Install [DepReach from PyPI](https://pypi.org/project/depreach/) in a separate
Python 3.10+ environment. Choose a [Node launcher](NPM_CLI.md) or an
[offline installation](OFFLINE.md) if needed.

```bash
python -m pip install --upgrade depreach
```

## Scan a checkout

Run this command from the application root. The `ci` command works
directly on your machine, without a CI runner.

```bash
depreach ci . --output .depreach-ci/run-1
```

The optional `depreach doctor .` command checks inputs and local readiness
offline. It can exit with code 3 if VDB is missing. A scan can refresh the
database. Alternatively, use
`--offline --advisories /path/to/osv.json` with an approved local snapshot.
See [data providers](CI.md#data-providers) before opting into remote OSV queries.

Open `.depreach-ci/run-1/index.html` to follow dependency paths, check coverage
gaps and review suggested changes. The default local policy reports findings
without failing on severity. See [policy and artifacts](CI.md#policies-and-artifacts)
for exit codes and stricter thresholds.

Use a new directory for each run. Omit `--output` to get an automatically
named folder under `.depreach-ci/`. Discovery skips that folder.
To [recheck a saved inventory](CI.md#recheck-without-a-checkout), run

```bash
depreach watch .depreach-ci/run-1 --output .depreach-ci/recheck-1
```

A recheck uses previously recorded versions. Rescan the checkout after a
dependency change. For an example that needs no project, registry or AI key,
try the [offline demo](START.md#try-an-offline-example).

## Inspect FastAPI routes offline

Use a version of DepReach that includes `routes`. Run from a trusted directory
outside the application. Supply a source path relative to the project root
and the top-level FastAPI binding.

```bash
depreach routes project --source src/api.py --app app
depreach routes project --source src/api.py --app app --target lib.parse --json
```

Adding `--target` checks each discovered handler for a static call path to
the named local function. Exit 3 indicates incomplete evidence. A path
does not establish runtime impact. See the [reproducible FastAPI example](FASTAPI.md#use-the-depreach-cli)
for the source files, text output and limitations.

To include immediate providers for all handlers, use the
[two-file overview example](FASTAPI_OVERVIEW.md).

```bash
depreach routes project --source api.py --app app --depends --target helper.parse
```

The command shows each registration and reviews each shared provider once.
Add `--json` to keep handler paths, registrations and provider paths in
separate lists.

For a handler with FastAPI dependencies, list its immediate providers with
`depreach routes project --source src/api.py --app app --handler api.submit --depends`.
Add `--provider api.validate --target helper.parse` to review a path from
one listed provider. See the [provider example](FASTAPI.md#trace-a-selected-provider-to-a-local-function)
for the source files and separate registration and call evidence.

## Inspect Express routes offline

Use a DepReach version with Express support and the optional `node`
extra in a trusted environment. FastAPI remains the default framework.
You can also select it explicitly with `--framework fastapi`.

```bash
depreach routes project --framework express --source server.js --app app
depreach routes project --framework express --source routes.js --app app --handler submit --target parse --json
```

See the [Express examples](EXPRESS.md) for the corresponding source files.
Use `--target` alone to review all discovered handlers, including those on
[same-file routers](EXPRESS.md#same-file-routers). Add `--handler` to review
one registered handler. Partial discovery or an inconclusive review exits 3.
No application code runs.

## Analyze a Python application

The dedicated Python scanner maps fix patches to possible static call paths.
For a trusted Python application with a resolved environment, Poetry lock,
Pipenv project or exact requirements pins, run

```bash
depreach -i ./my-app -o report.json --cache --sarif report.sarif
```

An inventory built from requirements alone may omit transitive packages.
Reading a virtual environment can invoke its interpreter through cyclonedx-py.
Use only trusted environments. For `uv.lock`, use the checkout scan above.

DepReach checks downloaded Python source archives against PyPI SHA-256
digests. Missing dependency sources can prevent a conclusion. A local
source override asserts the version you supply. Read the
[source and inventory contract](PYTHON_REACHABILITY.md#source-and-inventory-handling)
before relying on the result.

### Options

| Option | Effect |
| --- | --- |
| `-i`, `--input` | Select the application directory. |
| `-o`, `--output` | Set the JSON filename under `reports/<project_name>/`. |
| `--skip-update` | Use an existing populated VDB without refreshing it. |
| `--cache` | Cache reachability results in SQLite. |
| `-j`, `--jobs` | Set parallel reachability jobs. The default is six. |
| `--ignore` | Omit comma-separated package names such as `flask,requests`. |
| `--sarif` | Write SARIF 2.1 to a separate path. |
| `--dependency-source` | Add a source root for intermediate libraries. Repeat as needed. |
| `--package-source` | Supply source for one package version as `pkg:pypi/name@version=path`. |
| `--include-tests` | Include first-party tests in the analysis roots. |
| `--entrypoint` | Restrict the search to a specified entry symbol. |
| `--target-environment` | Supply JSON marker overrides for pinned requirements. |
| `--requirements` | Specify an absolute requirements path or one relative to the project. |
| `--all-environments` | Keep marker alternatives. Conflicting versions represent distinct possibilities. |

### Results

The example writes `report.json`, `scan-summary.json`, `my-app_sbom.json`,
`dependency-sources.json` and `report.html` under `reports/my-app/`.
The SARIF file goes to the requested path. Check the summary for ignored
packages, coverage and database refresh status even when the report is empty.

| Python scan exit code | Meaning |
| --- | --- |
| 0 | No known vulnerabilities matched the supplied inventory. |
| 1 | Findings exist, with no modeled path found for any of them. |
| 2 | At least one modeled path reaches a patch-associated function. |
| 3 | Analysis is inconclusive with no reachable finding. |
| 4 | Scan or export failed. |

Argument syntax errors also return 2. These scan codes apply to the dedicated
Python command. The general `ci` command uses [its own policy](CI.md#policies-and-artifacts).
A path alone cannot establish exploitability. A missing path cannot establish
safety. Both `unknown` and `unsupported` have `is_reachable: null`.
See [result semantics](PYTHON_REACHABILITY.md#result-semantics).

### Use as a library

```python
from depreach import run

findings, exit_code = run(
    input_dir="./my-app",
    output_file="report.json",
    cache=True,
    jobs=6,
    sarif_path="report.sarif",
)
```

### Preview an update

Use a prior report and the matching requirements file to
[preview a change](AUTOFIX.md#try-it-locally) without writing to the application.

```bash
depreach fix --dry-run -i reports/my-app/report.json --requirements ./my-app/requirements.txt
```

Verify the candidate with a rescan and [comparable tests](AUTOFIX.md#test-the-project-before-writing).
When sharing results, review the [AI preview](AI_REVIEW.md#preview-before-sending)
before sending any data to a provider.

## Verification

From a trusted DepReach source checkout in a fresh virtual environment, run

```bash
python -m pip install -e ".[dev,node]"
python -m pytest tests -q -rs
```

The regression suite runs offline. For focused checks see the
[adapter tests](ADAPTER_CHECKS.md) and [labeled evaluation corpus](EVALUATION.md).
The separate optional command `python -m scripts.benchmark_python --clone`
downloads pinned Requests and Werkzeug sources and real fix diffs, analyzes
eight small examples and writes evidence to `reports/python-benchmark/`.
These cases measure behavior on specific inputs. They cannot establish
accuracy across the Python ecosystem.
