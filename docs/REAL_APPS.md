# Historical Python application benchmarks

These measurements come from a September 19, 2026 experiment and a later
v3 reanalysis. The original host used PowerShell, Python 3.10 and a checkout
at `C:\Projects\DepReach`. Paths below are relative to the DepReach
repository root. Replace the interpreter path as needed. For the current
Ubuntu CI flow use the [Linux quick start](START.md).

The experiment used historical releases with unmodified source and
dependency declarations. They are reference inputs for reproducing the
measurements. Do not deploy them as current applications.

| Application | Description | Release | Commit |
|---|---|---|---|
| [Whoogle Search](https://github.com/benbusby/whoogle-search/tree/v0.8.2) | Flask search application | v0.8.2 | `5ae9160d380f7188a281b70b5665e51937e5f467` |
| [Linkding](https://github.com/sissbruecker/linkding/tree/v1.20.0) | Django bookmark manager | v1.20.0 | `f071423f1e29f2781b9dc31c2ce8cfce9b8a5a50` |

The checkouts lived in `tests_local/real_apps/whoogle-search` and
`tests_local/real_apps/linkding`. Their pinned `requirements.txt` files
contained 36 and 38 entries respectively. These counts describe the
manifests. Deployed environments were not verified. Static analysis of these
files needs neither installation of the applications' dependencies nor
execution of either application.

## Historical setup

Run these PowerShell examples in the same shell from a trusted DepReach
checkout. Use a separate environment for DepReach. The original experiment
used VDB 6.6.1. DepReach depends on the VDB 6 API and database format and
specifies `<7` in its dependencies.

```powershell
& C:\Python10\python.exe -m venv .venv-eval
if ($LASTEXITCODE -ne 0) { throw 'Could not create the virtual environment' }
$py = (Resolve-Path .\.venv-eval\Scripts\python.exe).Path
& $py -m pip install -e '.[dev]' 'appthreat-vulnerability-db==6.6.1'
if ($LASTEXITCODE -ne 0) { throw 'Could not install DepReach' }
& $py -m pytest tests -q
```

## Focused experiment with three known advisories

The [benchmark](../scripts/benchmark_real_apps.py) supplies three
package and advisory pairs along with their fix references. It checks the
revisions and working trees, builds SBOMs and retrieves versioned sources
from PyPI and published fixes from GitHub. It includes Flask 2.2.3 as an
intermediate dependency for Werkzeug. This optional networked experiment
is separate from offline regression tests. It does not need VDB.

```powershell
& $py -m scripts.benchmark_real_apps --clone
if ($LASTEXITCODE -ne 0) { throw 'Benchmark failed to complete' }
```

Exit 0 means the selected cases completed. The experiment neither inventories
all advisories nor measures security across the Python ecosystem. Open
`reports/real-apps-focused/summary.json` for the results and the two
application subdirectories for `report.html`, `report.json` and
`report.sarif`.

| Application and package | Advisory | Initial result |
|---|---|---|
| Whoogle / Requests 2.28.2 | CVE-2023-32681 | `reachable` |
| Whoogle / Werkzeug 2.2.3 | CVE-2024-49766 | `unknown` |
| Linkding / Requests 2.31.0 | CVE-2024-35195 | `unknown` |

For the first case the analyzer found this possible path to a function
associated with a published fix.

```text
app.request.Request.send
 -> requests.api.get
 -> requests.api.request
 -> requests.sessions.Session.request
 -> requests.sessions.Session.send
 -> requests.sessions.SessionRedirectMixin.resolve_redirects
 -> requests.sessions.SessionRedirectMixin.rebuild_proxies
```

For Whoogle and Werkzeug, the patch mapped to `werkzeug.security.safe_join`.
Unresolved calls, Flask behavior and collisions between `setup.py` files in
source distributions limited the analysis. It could not establish a path.

For Linkding, the patch mapped to `requests.adapters.HTTPAdapter.send`. The
analyzer could not resolve the selected adapter and some changes fell
outside functions. Both cases remained open for manual review. The JSON
and SARIF reports preserve mappings, source locations and available paths.

## Database for the separate full inventory scan

The ordinary Python CLI first matches manifest versions to advisories and
their references in AppThreat VDB. It then uses dependency sources and fix
commits to build the modeled call graph. VDB is independent of DepReach's
SQLite cache of analysis results.

An older local database contained the index but lacked `data.vdb6`.
The reason for the incomplete download was unknown. The index alone could
not supply advisory records and fix references. The example below keeps
the previous database intact and uses a separate directory for an
application-package snapshot without OS distribution data.

The compressed OCI image was about 0.27 GiB at the time of the check.
Extraction requires more space. The focused experiment did not download
the full database. To reproduce the separate database setup, see the
[VDB 6.6.1 instructions](https://github.com/AppThreat/vulnerability-db/blob/v6.6.1/README.md).

```powershell
$env:VDB_HOME = Join-Path (Get-Location).Path 'data\vdb-real-apps'
$env:VDB_CACHE = Join-Path (Get-Location).Path 'data\vdb-real-apps-cache'
$env:VDB_DATABASE_URL = 'ghcr.io/appthreat/vdbxz-app:v6.5.x'
$env:VDB_APP_ONLY_DATABASE_URL = $env:VDB_DATABASE_URL
& $py -m vdb.cli --download-image
if ($LASTEXITCODE -ne 0) { throw 'Database download failed' }

# Check both the data and index tables for readable records.
& $py -c "from scripts.composition_analysis import ensure_vdb_available; ensure_vdb_available(); print('VDB ready')"
if ($LASTEXITCODE -ne 0) { throw 'Check the VDB download and both database files' }
Get-ChildItem -LiteralPath $env:VDB_HOME -File | Select-Object Name,Length
```

Restore `$py` and the `VDB_*` variables if you open another shell.
Coverage depends on the chosen database. Keep the snapshot identity when
comparing runs. The image tag can change over time.

## Historical full CLI runs

The Whoogle run explicitly supplied Flask sources as an intermediate
dependency on the path from the application to Werkzeug. These commands
use the populated local VDB. `--skip-update` skips the database refresh.
Source and patch retrieval may still use the network.

```powershell
$flaskSource = & $py -c "from scripts.source_store import download_purl_source; print(download_purl_source('pkg:pypi/flask@2.2.3', 'data'))"
if ($LASTEXITCODE -ne 0) { throw 'Could not obtain the Flask source' }

& $py .\depreach.py -i .\tests_local\real_apps\whoogle-search -o report.json --skip-update --cache -j 2 --dependency-source $flaskSource --sarif .\reports\whoogle-search\report.sarif
$whoogleExit = $LASTEXITCODE
Write-Host "Whoogle exit code $whoogleExit"
if ($whoogleExit -eq 4) { throw 'Whoogle scan failed' }

& $py .\depreach.py -i .\tests_local\real_apps\linkding -o report.json --skip-update --cache -j 2 --sarif .\reports\linkding\report.sarif
$linkdingExit = $LASTEXITCODE
Write-Host "Linkding exit code $linkdingExit"
if ($linkdingExit -eq 4) { throw 'Linkding scan failed' }
```

For the Python `depreach -i` analysis, the exit codes have the following
meanings. The [CI command](CI.md#policies-and-artifacts) uses a separate policy.

| Code | Outcome |
|---|---|
| 0 | No advisory matched this inventory in the selected database. |
| 1 | No modeled path was found for any of the findings. |
| 2 | At least one modeled path was found. |
| 3 | At least one result is inconclusive and no path was found. |
| 4 | The scan failed. |

Inspect `reports/whoogle-search/report.html` and
`reports/linkding/report.html`. The full reports are separate from the
three-case experiment. In JSON inspect `reachability.status`, `mappings`,
`paths`, `reasons` and `diagnostics`. A fix may include refactoring and
additional checks. A static path alone does not establish argument values,
HTTP entry points or runtime exploitability.

## v3 reanalysis of a fixed finding set

The comparison kept the original Whoogle inventory and 65 findings fixed.

| Metric | Initial | v3 |
|---|---:|---:|
| Findings with a possible path | 3 | 8 |
| Unknown | 62 | 57 |
| Findings with mapped functions | 23 | 35 |
| No path found with no blocking gaps | 0 | 0 |

Additional modeled paths included Flask session handling and the Requests
HTTP adapter. A separate v3 recheck of Linkding also returned `reachable`
for CVE-2024-35195. Edges through callback arguments represent possible
calls. They do not prove execution on every run. A lower unknown count
alone does not establish better accuracy.

The original `reports/whoogle-search/report.json` was retained. The v3
report directory also contained `report-v3.json`, `report-v3.sarif` and a
refreshed `report.html`. The fixed-set comparison was recorded in
`reports/whoogle-v3-final/comparison.json`.

In the HTML report **Fix diff / function mapping** shows changed files,
old context, added and removed lines, and the parent revision of the fix.
**Evidence / limitations** lists mapped functions, mapping methods, paths
and reasons for uncertainty.

The JSON fields `function_results` and `call_path_status` separate whether
the model found a path from whether the evidence supports a negative
conclusion. A `not_found` path with overall status `unknown` cannot justify
suppressing a finding. The later analysis excluded unrelated import errors
from negative decisions. Unresolved calls in Whoogle still limited most
conclusions.
