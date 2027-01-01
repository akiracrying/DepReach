# Review static Go calls for one build

Use this development feature to answer a narrow question. Can a modeled
call chain from the selected executable's main function end at a reviewed
function in an affected module version? For package paths alone, use the
[Go inventory scan](CI.md#go-package-imports). It needs no SDK or review.

## Capture the selected build

Use a trusted Go 1.24 or newer toolchain and a read-only copy of a known
successful build with a populated module cache. Build the helper on the
host before selecting the target architecture. Run the following in a
trusted job, with `APP` pointing at the main module root, `WORK` an empty external
directory and `DEPREACH` a pinned DepReach checkout. Use the same toolchain,
source snapshot, module cache, platform, tags and compiler settings as the
build. This example selects a single main in the module root.

~~~bash
set -eu
mkdir "$WORK/inventory"
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOENV=off GOFLAGS=
cd "$DEPREACH"
go build -buildvcs=false -o "$WORK/capture" scripts/go_calls.go
cd "$APP"
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
go list -buildvcs=false -mod=readonly -tags=prod -deps -json . > "$WORK/inventory/go-deps.json"
"$WORK/capture" -app "$APP" -modules "$(go env GOMODCACHE)"   -deps "$WORK/inventory/go-deps.json" -goos "$GOOS" -goarch "$GOARCH"   -tags prod > "$WORK/calls.json"
sha256sum "$WORK/calls.json"
~~~

The helper also ships as `scripts/go_calls.go` in the Python package.
For an executable in a subdirectory, use `./cmd/service` in the listing
and keep the same module root. Omit both tag flags for the default build.
Use separate, stable source copies without links, particularly on Windows
where the helper cannot check hard link counts. Keep both captures private.
The listing can contain local paths. The call capture includes package names,
function names, selected file basenames, source digests and line numbers.

The helper reads selected sources from the explicit roots. It never uses
`Dir` or `GoMod` to find files. It checks build constraints, file selection
and direct imports and uses the Go parser and type checker. It does not run
application code. It rejects replacements, vendor remapping, cgo, test
packages and incomplete capture graphs. Run it in an isolated job with
bounded memory and CPU. Trust in that job and the reviewer is essential.
The consumer does not independently reconstruct source from a binary.

## Approve a target

Keep an approval outside the scanned directory and outside untrusted PR
control. Independently review the build, digest and source mapping against
the advisory for that version. A party that controls both the capture and
the approval can supply false evidence. The following shape uses illustrative
placeholders. Replace the build identity and both hashes with approved values.

~~~json
{
  "format": "depreach.go.review",
  "schema_version": 1,
  "calls_sha256": "<sha256 of exact calls.json bytes>",
  "build": {
    "go_version": "go1.27.5",
    "goos": "linux",
    "goarch": "amd64",
    "tags": ["prod"],
    "cgo": false
  },
  "entry": "example.org/app",
  "targets": [{
    "advisory": "TEST-GO-1",
    "purl": "pkg:golang/example.org/leaf@v1.2.3",
    "package": "example.org/leaf/codec",
    "symbol": "Writer.Encode",
    "file": "codec_linux.go",
    "line": 7,
    "sha256": "<sha256 of the entire selected source file>"
  }]
}
~~~

Use lowercase SHA-256 hex, a sorted unique list of build tags, a physical
one-based declaration line and a symbol such as `Encode` or `Writer.Encode`.
Value and pointer receivers share the Go declared type name. A bulletin
must match by ID or alias. The approved import must agree with complete
OSV package scope. The reviewer determines applicability to this build,
including advisory-specific platform conditions.

## Scan without running Go

Transfer the approved artifacts and a local OSV snapshot into the scan
job. Keep only the original `go-deps.json` in the inventory directory.

~~~bash
depreach ci "$WORK/inventory" --offline --advisories "$WORK/osv.json"   --go-calls "$WORK/calls.json" --go-reviewed-targets "$WORK/approved.json"   --fail-on high -o "$WORK/report"
~~~

Inspect **Go static call review** in the HTML report. JSON and SARIF
expose `go_call_evidence` separately from the module finding and the OSV
package comparison. The report can disclose local package and function
names, build tags, line numbers and hashes. The scan omits source text,
filenames from the capture and absolute build paths.

| Status | Meaning within the selected build |
| --- | --- |
| reachable | A static path leads to at least one approved target. Inspect the call sites, definitions and remaining gaps. |
| no_path_found | The modeled traversal finished without finding a path from main. A blank import alone cannot establish one. |
| unknown | No path was established and a reachable caller or a search limit leaves a gap. |
| unsupported | No reviewed mapping covers this finding. |

The traversal starts at main. Package initialization, runtime feasibility,
general control flow and exploit conditions are outside its scope. It follows
direct functions and supported concrete methods. Interface dispatch, function
variables, closures, reflection, opaque standard library calls and unresolved
generic calls can leave gaps. Only callers visited from main contribute gaps.
A witness can coexist with uncertainty. The inventory verdict and open risk
remain unchanged. Use `--require-complete` to fail on partial review. Invalid
inputs cause scan error 4. A watch recheck needs a fresh review for calls.

The listing and capture each have a 16 MiB limit. The helper also limits
source input to 16 MiB total and 2 MiB per file, with 1,024 non-standard
packages and 4,096 files. The review accepts at most 1 MiB and 256 targets.
Traversal covers at most 20,000 functions, 100,000 calls and 64 calls per
path. At most eight shortest witnesses per finding appear in the report.

## Inspect a possible application entry

The optional Python API inspects one named, non-method function other than
`main` in the captured executable package. Use the original trusted CI project
from `summary.json` and its matching row from `findings.json`. Supply the same
four paths as the main review and independently select the declaration from
the approved capture. For example, given a reviewed handler declaration:

```python
from scripts.go_entry_review import review

result = review(
    inventory_dir / "go-deps.json", calls_path, catalog_path, report_dir,
    project=project, finding=finding, package="example.org/application",
    symbol="Handle", file="main.go", line=10, sha256=approved_file_sha256,
)
```

All paths are Python `Path` objects. The API checks the captured file digest,
without reading a live source tree. It rechecks the installation paths and
main evidence and requires exactly one matching reviewed target. A mismatch
or ambiguity raises `ValueError`. Keep the original reports trusted. The
fingerprint identifies a finding and does not authenticate report contents.

`path_found` means a static path exists **if the function is called**.
Inspect `reasons` even with a witness. Without a witness, gaps give `unknown`
and a complete traversal gives `no_path_found` within this model. Selection
cannot establish HTTP registration, runtime reachability or exploitability.
The result leaves `is_reachable` null and never changes the main analysis,
policy decision or risk status.

### Run the local entry review

From the pinned DepReach checkout, set `FINGERPRINT` to the exact finding
fingerprint in the trusted report and `FILE_SHA256` to the independently
approved digest of the handler file. Replace the sample declaration with
the one in your capture. No Go installation or application checkout is needed.

~~~bash
python -m scripts.go_entry_review "$WORK/inventory/go-deps.json" \
  --report "$WORK/report" --go-calls "$WORK/calls.json" \
  --go-reviewed-targets "$WORK/approved.json" --fingerprint "$FINGERPRINT" \
  --package example.org/application --symbol Handle --file main.go \
  --line 10 --sha256 "$FILE_SHA256"
~~~

The CLI reads `summary.json` and `findings.json` from the report directory
(up to 16 MiB each). Before selection it checks the exact findings bytes
against `findings_sha256` in the trusted summary. Missing digests and even
whitespace changes fail this check. It requires a unique finding and project, the same
Go inventory provider and digest, executable package, build profile, call
capture and target review. Exit 0 emits a conditional JSON result on stdout,
including for `unknown`. Invalid evidence exits 4 and syntax errors exit 2.
Keep the output private because it includes captured filenames. The command
does not rewrite the report or affect the CI exit code.

### Compare explicit entries

The Python API `scripts.go_entry_review.compare` takes the same paths,
project and finding as `review`. Replace the five declaration arguments
with `entries`, a list of 1 to 16 distinct pins in request order. Each
function has its own traversal and gaps on the same validated graph.

For the CLI, approve a UTF-8 JSON file outside the inventory and report
directories (64 KiB maximum). Use the exact finding fingerprint and the
two hashes from the project's `go_calls`. For example, on a trusted host
with the reviewed values exported, prepare the following selection:

~~~bash
cat > "$WORK/entries.json" <<EOF
{
  "schema_version": 1,
  "fingerprint": "$FINGERPRINT",
  "calls_sha256": "$CALLS_SHA256",
  "review_sha256": "$REVIEW_SHA256",
  "entries": [
    {"package":"example.org/application","symbol":"Handle","file":"main.go","line":10,"sha256":"$FILE_SHA256"},
    {"package":"example.org/application","symbol":"Idle","file":"main.go","line":20,"sha256":"$FILE_SHA256"}
  ]
}
EOF
sha256sum "$WORK/entries.json"
~~~

Provide the approved lowercase digest independently as `SELECTION_SHA256`
to the offline job. Never derive approval from the job's untrusted copy.

~~~bash
python -m scripts.go_entry_compare "$WORK/inventory/go-deps.json" \
  --report "$WORK/report" --go-calls "$WORK/calls.json" \
  --go-reviewed-targets "$WORK/approved.json" --fingerprint "$FINGERPRINT" \
  --selection "$WORK/entries.json" --selection-sha256 "$SELECTION_SHA256"
~~~

The JSON `results` array follows selection order. A stale digest, changed
build, duplicate key or function, unknown field or invalid pin rejects the
whole request with exit 4. No entry implies registration or execution.

### Replay the authored comparison corpus

Run `python -m scripts.evaluate_go_entries` in the repository. Version 1
uses three functions in one synthetic build. It compares pinned declarations,
build metadata, reviewed targets, installation references, call chains and
gaps. The denominator includes expected uncertainty, abstentions, incorrect
conclusions and skips alongside correct decisions. The last three failure
categories (abstentions, incorrect conclusions and skips) trigger exit 1.
This small regression corpus does not measure real-world detection accuracy.

### Include one conditional entry in offline CI

Use the approved selection format above with exactly one entry and the
fingerprint of a finding already identified for this build. Approve the
digest of that single-entry file separately. Use a fresh output directory.

~~~bash
depreach ci "$WORK/inventory" --offline --advisories "$WORK/osv.json" \
  --go-calls "$WORK/calls.json" --go-reviewed-targets "$WORK/approved.json" \
  --go-entry "$WORK/entry.json" "$ENTRY_SHA256" --fail-on high -o "$WORK/with-entry"
~~~

The optional top-level `go_entry_review` in `summary.json` contains the
conditional result. Missing or mismatched evidence produces `unknown`
with `go_entry_review_unavailable` and no witness. The main review,
findings, policy and exit code remain independent. Omit the option to
leave the field absent. Keep the summary private as it includes file names.
