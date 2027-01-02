# Conditional Go HTTP handler review

Use a trusted source checkout with the development environment installed and
Go 1.27.5 on PATH for this synthetic example. Run from the repository root.
Only the authored parser is compiled. The checkout under analysis need not
compile. No module is loaded and no target code runs.

On Linux, set the build environment before running the Python block.

```sh
export GOENV=off GOFLAGS='' GOWORK=off GOTOOLCHAIN=local GOPROXY=off GO111MODULE=off CGO_ENABLED=0
```

On Windows use PowerShell.

```powershell
$env:GOENV='off'
$env:GOFLAGS=''
$env:GOWORK='off'
$env:GOTOOLCHAIN='local'
$env:GOPROXY='off'
$env:GO111MODULE='off'
$env:CGO_ENABLED='0'
```

Run the following with the project's Python interpreter. The harness constructs
synthetic go list records, a call capture, reviewed target, local OSV record and
saved CI report. It does not derive a real build graph from these snippets.

```python
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from scripts.evaluate_go_http import prepare

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    helper = root / "http-parser.exe"
    subprocess.run(["go", "build", "-o", helper, "scripts/go_http_entries.go"], check=True)
    subprocess.run([sys.executable, "-B", "-m", "scripts.evaluate_go_http",
                    "--helper", helper], check=True)

    case = prepare(root, "sibling")
    raw = subprocess.check_output([helper, case.go_calls, case.application, "app.go"])
    case.discovery.write_bytes(raw)
    command = [
        sys.executable, "-B", "-m", "scripts.go_http_review", case.inventory,
        "--report", case.report, "--application", case.application,
        "--go-calls", case.go_calls, "--go-reviewed-targets", case.go_reviewed_targets,
        "--discovery", case.discovery, "--discovery-sha256", hashlib.sha256(raw).hexdigest(),
        "--summary-sha256", case.summary_sha256, "--fingerprint", case.fingerprint,
    ]
    batch = command[:command.index("--fingerprint")] + ["--batch"]
    subprocess.run(batch, check=True)
    group = json.loads(subprocess.check_output(batch + ["--json"]))
    assert group["eligible"] == group["pairs"] == 1
    subprocess.run(command, check=True)
    report = json.loads(subprocess.check_output(command + ["--json"]))
    result, = report["results"]
    assert result["status"] == "path_found"
    assert result["entry"]["file"] == "views.go"
    assert result["registration_proven"] is False
    assert result["is_reachable"] is None
    print([step["symbol"] for step in result["witnesses"][0]["steps"]])
```

Expect ten correct corpus results, three cases of expected uncertainty and
one unknown path. The sibling example prints `Handle -> Run -> Forward -> Writer.Encode`
as a list. Main has no modeled path. The review leaves the original finding and
release decision unchanged. A handler path depends on registration and invocation.
It does not establish runtime exposure or exploitability.

## Batch and CI

Use `--batch` instead of `--fingerprint ID` to select exact matches from one
saved project. Unknown rows retain reasons. The limits are 1024 findings,
16 targets, 16 handlers and 64 handler-target pairs. Inspect omitted counts.
The corpus includes a two-target batch, a missing module inventory, an indirect
call and a direct `http.Handle` with an inline `http.HandlerFunc`.

For offline CI with `--go-calls` and `--go-reviewed-targets`, add
`--go-http APP_DIRECTORY DISCOVERY_JSON DISCOVERY_SHA256` without `--go-entry`.
Only the separate `go_http_review` summary is added. Missing or stale evidence
leaves Main and policy unchanged. Compare two single selections with
`scripts.go_http_review.compare(before, after)` using the request objects above.
Review coverage gaps before interpreting changes.

## Production trust boundary

Use an isolated, trusted producer with the matching Go version. Give the helper
the approved calls JSON, directory containing the active main package files and
one registration filename. Preserve stdout as bytes. The helper trusts the
capture's active file selection and build settings. It checks hashes for up to
32 active application files (256 KiB each) and reads literal HandleFunc calls
in the selected file. It supports the default mux and one unescaped local
ServeMux with straight-line registrations. Branches on the custom mux, wrappers
and dynamic dispatch can leave gaps. At most 64 registrations are retained.
The review compares up to 16 distinct handlers and reports omissions.

The example computes digests locally solely for reproducibility. In production,
obtain both expected digests and the finding fingerprint independently from
the trusted pipeline. Protect the producer, parser binary, source snapshot,
CI report, original inventory, call capture and review catalog. Never take
an executable or expected hash from the scanned project. A hash alone cannot
authenticate its producer. The scanner never invokes Go. The separate corpus
harness executes the supplied helper and belongs in a trusted development job.

Missing capture files, stale hashes or mismatched Go toolchain versions stop
discovery. The reviewed build reader requires a supported platform, Go 1.24+
and cgo disabled. The offline review exits 4 on invalid evidence, 2 on argument
errors and 0 for a valid result including uncertainty. A missing path does not
prove safety. Consult JSON for per-handler limitations and exact source identities.
