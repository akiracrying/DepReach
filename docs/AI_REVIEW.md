# Optional API review

DepReach builds dependency and static call paths locally. Optional AI review
can suggest follow-up checks through OpenAI, DeepSeek or Claude. Model
responses cannot change severity, call paths, reachability or exit codes.
The CI command `depreach explain` writes separate files. The legacy
`depreach-review` interface appends `ai_reviews` to its output and has a
different disclosure policy.

Before preparing a review, `explain` and `rank` check the saved
[advisory source](CI.md#recheck-without-a-checkout) and its active
observations. A supply chain comparison also checks that the two revisions
agree on their source and fit within one snapshot. Contradictions stop
the review before the model request. The original scan remains unchanged.
Protect the retained report separately. These checks do not fetch or
authenticate an advisory database.

For a single Python or npm project, preview the
[generated review workflow](CI.md#generate-a-read-only-github-job) with
`depreach init . --reachability --ai-preview --ai-scope reachability`.
The scanner selects the entry point deterministically. The optional
preview shows the evidence a model could receive. It never calls a model
or asks one to find a function.

## Compare review priorities

Use the development build to compare a local review queue with an optional
model suggestion. Start from a trusted, unchanged CI run containing
[reviewed paths and optional test observations](#review-paths-and-test-observations).
Give each output a new path outside that run.

A [Node 24 type-stripping review](NPM.md#typescript-entries-under-node-24)
uses the same npm catalog. `rank` checks the recorded profile and first-party
entry before emitting `language=typescript` and `test_status=absent`.
The anonymous candidate omits file names, function names and source text.

```bash
depreach rank reports/checked --catalog approved/reviewed.json \
  --provider openai --model MODEL_ID --limit 12 --dry-run \
  -o reports/priority.json --html reports/priority.html
```

The default is an offline preview. Inspect the request under **Inspect the
outbound request**. To compare a live response, explicitly pass `--live`
instead of `--dry-run`, supply a model identifier and the provider credential,
and choose fresh output names. The same three providers as `explain` are
available. Use a trusted job with a fixed checkout and no untrusted code.

Without `--catalog` the queue contains recorded witnesses. For one root
Python or npm project, the exact catalog used for the scan can also add unconfirmed
combinations of recorded entry, affected installation and reviewed target.
These are questions for the reviewer. An unmatched copy cannot borrow a
static path or V8 observation from its sibling. A Python test observation
can exist independently of a path. No code, archives or checkout paths
are opened to discover additional calls.

* The first 1–32 eligible records in report order form the window (default
  12, witnesses first within each finding). Check `omitted` before drawing
  conclusions. Only this window is sorted. Witnesses precede unconfirmed
  pairs. Test observations, gaps, duplicate copies, shorter paths and
  stable local indices break ties.
* The local JSON retains one-based indices, binding hashes, the scan exit
  code, policy, model, input fingerprint and both orders. The provider
  sees a fresh batch ID, disposable candidate and evidence IDs, language,
  path and test categories, depth capped at 64 and flags for gaps and
  duplicate installations. Package names, advisories, file and function
  names, source text, local hashes and indices stay out of the request.
* Live review requires at least two candidates and allows one attempt.
  Defaults cap serialized input at 24,000 characters, output and total
  output reservation at 1,024 tokens each. `--timeout` defaults to 30
  seconds for socket reads and accepting a result. A late reply is ignored.
  Use a job timeout for a hard wall-clock limit. Reservations and elapsed
  milliseconds are local measurements. Enforce currency caps at the provider.
* A valid suggestion must cite every pair exactly once in the current
  batch and select one allowed next check. Abstention, refusal, malformed
  replies and timeouts preserve the baseline. Changed validated inputs
  invalidate the comparison. The command returns 0 for a written report,
  2 for invalid arguments and 4 for invalid saved data or output failures.
  Continue to gate the pipeline on the original scan.

`positions_changed` measures disagreement. It cannot establish accuracy,
runtime reachability, exploitation or a verified repair. The offline tests
use simulated replies. Benefits on real review queues remain unmeasured.

### Rank build witnesses

Use the same command without `--catalog` on a dedicated, trusted build
review. Each record points to one witness on one affected installation.

```bash
depreach rank reports/checked --dry-run --limit 12 \
  -o reports/build-priority.json --html reports/build-priority.html
```

| Report | Adapter sent with each candidate | Local checks include |
|---|---|---|
| [Go](GO_CALLS.md) | `go` | Package imports, symbols, selected build and source hashes |
| [Java, Kotlin, Scala, Clojure or Groovy](JVM_CALLS.md) | `jvm` | Maven scopes or [selected Gradle runtime copies](JVM_CALLS.md#use-a-gradle-runtime-classpath), JAR hashes, owner, full descriptor, generated methods and instruction offsets |
| [.NET](DOTNET_CALLS.md) | `dotnet` | NuGet target, assembly identity, exact entry, method token and signature, including F# and Visual Basic |
| [Rust](RUST_CALLS.md) | `rust` | Selected crate, lock edges, compiler features and source identity |
| [PHP](PHP_CALLS.md) | `php` | Runtime Composer packages, class identities and source revisions |
| [Ruby](RUBY_CALLS.md) | `ruby` | Selected gem, platform, class and singleton method |
| [Dart](DART_CALLS.md) | `dart` | Hosted Pub versions, main and development paths, source digests, UTF-16 offsets and call edges |
| [Swift](SWIFT_CALLS.md) | `swift` | SwiftPM checkout revisions, module ownership, SIL digests, symbols and direct calls |
| [Erlang](REBAR_LOCK.md#review-compiled-erlang-calls) | `erlang` | Approved Rebar3 selection, BEAM digests, module ownership, function arities and call sites |
| [Elixir](HEX_LOCK.md#review-compiled-elixir-calls) | `elixir` | Approved Mix production graph, BEAM ownership, function arities and call offsets |
| [Deno](DENO_LOCK.md#review-deno-esm-calls) | `deno` | Approved npm instances, ESM source hashes, entry and target ownership, call sites and visits |
| [Gleam](GLEAM.md#review-compiled-gleam-calls) | `gleam` | Main roots, approved Hex links, BEAM ownership, entry, arities and call offsets |
| [R](RENV_LOCK.md#review-r-namespace-calls) | `r` | Approved renv roots, CRAN or Bioconductor identities, selected namespace exports, source digests and declaration and call lines |
| [Julia](JULIA_BUILD.md#review-julia-module-calls) | `julia` | Approved General UUIDs, selected project edges, module digests, method arities and call sites |
| [Haskell](CABAL_BUILD.md#review-haskell-io-calls) | `haskell` | Executable component, exact Cabal library units, GHC source fingerprints, method arities and ordered Core bindings |
| [OCaml](OPAM_BUILD.md#review-typed-ocaml-calls) | `ocaml` | Approved opam owners, compiler version, typed module digests, arities, definition lines, call sites and ordered visits |
| [C and C++](CPP_CALLS.md) | `cpp` | Conan host or vcpkg target selection, object and IR hashes, exact linker symbols, function ranges and call sites |

Use `project_index`, `finding_index` and `witness_index` to find the original
steps under `<adapter>_call_evidence.witnesses` in the project findings.
`instance_index` selects the matching entry in `component_refs`. All indices
start at one. Build candidates have one entry and take the target from the
witness. The model sees `path_status: witnessed` and `test_status: absent`.
A gap can reflect incomplete inventory, a lookup issue or a call limitation.
The adapter name does not assert which source language produced JVM or IL
bytecode. No build identifiers or source locations are sent.

`unknown` and `no_path_found` findings have no witness to prioritize.
They count as `unconfirmed_target`. `unsupported` counts as
`unreviewed_finding`. Check the original report for these cases even when
the comparison is empty. `--limit` caps the comparison, while validation
still covers every finding and witness. DepReach checks consistency with
the saved SBOM and original policy. It cannot authenticate a rewritten
report or prove that the build actually ran. Verify artifact provenance
before ranking. No application checkout or model key is needed for preview.

For Dart and Swift, a transitive path can be missing from the plain lock
and still appear in the approved build. DepReach checks each build path
against the selected graph, then checks the recorded call steps and the
target installation. The original lock assessment stays visible. A
development-only Pub package, a different Swift revision or an indirect
call without a witness cannot supply a candidate.

### Compare call reviews across CI runs

Use one trusted report directory per service or build. This example combines
two compiler jobs with a service that records Python or npm calls.

```sh
depreach rank reports/compiler --compare-run reports/library \
  --compare-run reports/service --limit 12 --dry-run \
  -o reports/team.json --html reports/team.html
```

Supply 2–16 distinct reports in the order you want to allocate places.
The comparison uses witnessed calls only. Omit `--catalog`, `--unresolved` and `--repairs`.
Without API credentials you can inspect the complete proposed request in
the HTML preview. A live comparison requires `--live` and an explicit
model. It uses at most one request for the entire queue. Run numbers,
exit codes, hashes and omissions stay local.

Each run provides its first `--limit` witnesses in report order. DepReach
sorts each pool by the usual priority and takes one candidate per run
per round until the global limit is reached. The selected calls are then
sorted together. Run number breaks feature ties before project number.
With a limit of two, a first run with two copies and a second run with one
witness contribute one candidate each. If the limit is smaller than the
number of eligible runs, earlier inputs get the available places.

The local JSON uses policy `review-priority-batch-v1`. Look up
`run_index` in `runs` for the selected count, original exit code and
omissions, including reports with no candidates. Numbering starts at one.
`scan_exit_codes` follows argument order. The compatibility field
`scan_exit_code` gives the first result only. Preserve every original
scan as a separate CI gate. A successful ranking command never clears a
failed scan.

All reports must pass validation before a request. The batch shares
limits of 256 MiB read, 32 MiB per file, 5,000 projects and 20,000
findings. Duplicate summaries, including reformatted copies, are rejected.
After a live attempt DepReach checks all consumed JSON files again, even
for runs over the limit. A mismatch prevents both outputs.

Both single and combined call review require original CI reports.
Rechecks, comparisons against a base, supply-chain gates, migration and
mitigation controls, applied changes, delivery and verification runs
belong to other workflows. DepReach recomputes policy results, including
the original age and coverage checks for KEV and EPSS when present.
The highest EPSS score and counts survive export. The full score list
and feed bytes do not. Consistency checks cannot authenticate a rewritten
report or a snapshot. Restrict write access to CI evidence.

### Prioritize unresolved call reviews

When a scanner cannot resolve an indirect call or verify a package
identity, a reviewer needs to know where to start. Build a queue from
one to sixteen distinct, trusted, original CI runs.

```sh
depreach rank reports/compiler --unresolved --compare-run reports/service \
  --limit 12 --dry-run -o reports/unresolved.json --html reports/unresolved.html
```

Use the same [saved call review inputs](#compare-call-reviews-across-ci-runs)
as for witnessed paths. Omit `--catalog` and `--repairs`. An eligible
finding has a reviewed call result of `unknown` with recorded limitations.
The unit of review is the whole finding. Its affected installations do
not imply a specific entry, target or call site. For example, an interface
call in a Go scan can leave the destination unknown. A package that appears
only in an inventory cannot enter the queue.

**Read the local report.** The `unresolved-priority-v1` policy records
each original CI exit code, severity policy and KEV gate result. A null
`kev_triggered` means the gate was off. Run numbers follow the input order.
Project and finding numbers start at one within each run and project
respectively. Use these positions to inspect the original evidence.

- `findings` counts all findings in the run. `unresolved` includes eligible
  findings beyond the limit. `candidates` counts the selected findings.
- `omitted` distinguishes witnessed paths, `no_path_found`, `unsupported`,
  inventory-only findings and eligible findings over the limit. A search
  that found no path has a different outcome from a search that stopped
  with unknowns. Neither outcome proves safety.
- The local order considers target identity gaps first, then analysis
  limits, indirect dispatch, partial inventory or lookup gaps, larger
  installation counts and more limitations. Input, project and finding
  order break ties. Each run contributes its best remaining finding once
  per round, in input order. The selected findings are sorted together.
  The default limit is 12 and the maximum is 32.

**Inspect the provider preview.** Each candidate contains disposable
identifiers, an adapter name, counts of installations and distinct recorded
limitations capped at 100, and four flags. `identity`, `bounded` and
`dispatch` reflect [specific recorded codes](../scripts/unresolved_rank.py).
An unknown code only contributes to the count. Some limitations describe
the whole analysis and cannot locate a specific missing edge. `partial`
records an incomplete inventory or lookup issue. Names, reason strings,
source, report positions, digests, advisory data and policy results stay local.

An optional `--live` comparison with an explicit model can suggest a
permutation and one next check for the first item. The choices are to
review identity, inspect dispatch, review analysis limits or collect build
evidence. Fewer than two candidates skip the request. Abstention, a bad
reference, an extra claim or a provider error leaves the baseline order
intact. Changes to a saved input during a request stop the export, including
changes in runs with no selected candidate. Keep the original CI exit codes
as the pipeline gates. A suggestion can never turn an unknown into a path.

### Compare priorities offline

From a development checkout, choose a fresh directory and run

```sh
python -m tests.rank_matrix --output reports/rank-controls
```

Read `summary.md` for the comparison table and `summary.json` for the
individual cases and denominators. Each of 23 profiles has a two-candidate
example and a fallback. The assigned review task asks for either the short
or the long path first. A valid order can still prioritize the wrong case.

| Outcome | Expected in the fixed set |
| --- | ---: |
| Orders compared | 23 |
| Baseline first choice matches the assignment | 12 of 23 |
| Scripted first choice matches the assignment | 12 of 23 |
| Valid but incorrect first choice | 11 of 23 |
| Explicit abstentions | 7 |
| Rejected replies | 6 |
| Simulated technical errors | 6 |
| Intentional skips for zero or one candidate | 4 |

These are regression controls. The 46 scenarios supply anonymous synthetic
candidates and scripted responses to the ranking command. They exercise
ordering, validation and fallback without a model, keys or network access.
They cannot estimate model quality. Separate end-to-end tests build reports
from [compiler fixtures](../tests/test_rank_compilers.py) and
[mixed CI jobs](../tests/test_rank_batch.py), then check the exact outgoing
fields and original CI results. CRAN and Bioconductor share the `r`
adapter. Conan and vcpkg share `cpp`. The provider cannot distinguish
those registries from the adapter name. A pilot needs independent labels
and real reviewer outcomes.

## Compare repair proposals

Start with trusted [CI proposal directories](AUTOFIX.md#verified-proposals)
created by this build. You can compare exact Python pins, npm lockfiles,
Cargo, Composer, Bundler, Pub and Yarn Classic proposals together. Store both outputs outside all
the input directories. No checkout or API key is needed for a preview.

```bash
depreach rank reports/api --repairs --compare-run reports/web \
  --dry-run --limit 12 -o reports/repairs.json --html reports/repairs.html
```

Each row covers **all** proposed edits in one project. Use the one-based
`run_index` in command-line order, then `project_index` in that run's
`summary.json` to inspect the proposal. Two copies of the same version
can require two edits while accounting for one finding. `transitive`
marks a changed instance outside the direct roots of a recorded graph.
An unset flag for flat pins does not establish a direct dependency.

The local order puts proposals with passing tests before and after the
change first, followed by untested proposals, then failed or blocked
checks. Within each group it favors more high or critical findings
removed, more findings removed overall, fewer remaining findings,
fewer version changes and fewer affected installations. Ties follow
input order. Counts saturate at 100. A joint check covers the combined
changes in that run. Reproduce any failure in isolation before assigning
it to one project. `scan_exit_codes` preserves every original exit code.

DepReach checks the saved proposal, plan, installation graph, original
and proposed inventories, rescan, and available before and after test
receipts. `repair_evidence` binds the proposal artifacts to the final
summary. Keep reports protected by your CI system. Checksums cannot
authenticate their source or reproduce the original registry selection.
The ranking step runs no project code and performs no fresh advisory lookup.

Use up to 16 runs and display 1 to 32 proposals. All proposals must
validate before the display limit takes effect. Each input file is
limited to 16 MiB, each run to 64 MiB and the batch to 128 MiB.
Projects without a proposal are counted separately. Inconsistent or
duplicate runs, older proposals without receipts, unsupported updates,
applied changes, deliveries, watch refreshes, comparisons and scans with
supplemental risk feeds require separate review. Invalid input returns
exit code 4. Use a fresh standard proposal scan in those cases.

Inspect the JSON `body` before enabling `--live --model MODEL` with
your chosen provider. Only disposable identifiers, the ecosystem,
capped counts, transitive and joint flags and test states describe
the candidates to the provider. Package identities, paths, test logs,
local hashes and scan exits stay local. The model may suggest a complete
order and one next check or abstain. A timeout, an invalid reply or a
request to apply an update leaves the original order in place. A live
comparison skips batches with fewer than two candidates. Review the
original evidence even if the order changes. No advice can enable
`--apply` or change a scan result.

The offline test `tests/test_repair_rank.py` compares a fixed reverse
order with the baseline for six pairs of authored reports. The baseline
selects the requested tested change, smaller outstanding count and higher
severity reduction. The reversed order selects the requested remaining
finding, regression and duplicate installation. The assignments are
evaluation labels kept outside the request. This verifies that a valid
reply can miss a review objective. It measures no provider's accuracy.

## Explain an update from a CI run

The development CLI has a separate command for update candidates. Preview
the exact outgoing bodies first. A preview uses neither credentials nor the
network. The example uses an illustrative model identifier.

```bash
depreach explain reports/run-1 --provider openai --model MODEL_ID \
  --dry-run --limit 3 --max-input-chars 24000 --max-tokens 500 \
  --max-total-tokens 1500 --output reports/explanations-preview.json \
  --html reports/explanations-preview.html
```

Inspect `entries[].body`. Evidence is restricted to structured fields from
the plan, metadata checks, rescan, open risks and application tests. Requests
exclude code, paths, package names, free-form descriptions, URLs and owners.
Use the one-based project and action indices to locate an item locally.
For Maven, NuGet, Composer, Bundler, Pub and Yarn, DepReach recomputes the plan evidence from the saved
project findings. It refuses inconsistent advice before contacting a
provider. The `build_export` evidence gives counts of direct dependencies
above affected packages, alternate routes and Maven scopes or NuGet targets.
For a [Composer patch](AUTOFIX.md#composer-patch-updates),
[Bundler patch](AUTOFIX.md#bundler-patch-updates),
[Dart Pub patch](AUTOFIX.md#dart-pub-patch-updates) or
[Yarn Classic patch](AUTOFIX.md#yarn-classic-patch-updates), `composer_lock`,
`bundler_lock`, `pub_lock` or `yarn_lock` reports the number of incoming requirements and selected packages after
both resolutions and the rescan. DepReach checks the proposal digest,
target, component graph and project test status before building the request.
Package and target names stay local. Protect the original report directory.
Consistent changes to every saved file can defeat local consistency checks.
To request opinions, supply a model available to your account, configure
the provider credential, remove `--dry-run` and choose a new output file.

The response must cite known evidence IDs. It cannot change a finding,
authorize an update or trigger a PR. Limits reserve the maximum output
per call, including failed attempts. Input characters and output tokens
bound usage. They do not establish a currency budget. A partial response
keeps `status: partial` and `scan_exit_code`. Always gate on the original
CI command. Inspect suggestions independently before acting.

### Read the offline page

The optional `--html` page shows each decision alongside the facts sent
to the model. Select a citation to jump to the corresponding fact in
that entry. The page has no scripts or external resources. Preview mode
shows the evidence without an opinion. A completed review can accompany
a failing scan. Use the scanner exit code for policy.

Choose new, distinct output paths. DepReach reserves both files before
making any provider request. A conflict at either path stops the command.

## Review dependency paths

To try this on fictional data without an API key, run
`depreach demo --extended --ai-preview -o .depreach-ci/demo`. Open
`.depreach-ci/demo/index.html` to compare the original scan, anonymized
evidence and request bodies. The example uses two transitive copies of a
single npm package. Its synthetic updates run separately and leave that
original report unchanged. No request leaves the machine.

Use this review to decide which dependency to examine first, including
when the advisory has no suggested fix. Start with a trusted, read-only
`depreach ci` report with inventory findings. Preview the exact request.

```bash
depreach explain reports/run-1 --scope dependencies \
  --provider openai --model offline-preview --dry-run \
  --output reports/dependencies.json --html reports/dependencies.html
```

The project and finding numbers identify the local rows in the CI report.
The request contains three groups of facts.

* **e1** counts affected package instances. Each instance has one selected
  direct or transitive path, or an unknown path. The deepest known path
  and a flag for additional parent edges give context. One package with
  two parents still counts as one instance.
* **e2** counts suggested versions and records whether the project inventory
  and advisory lookups were complete. A hint can be missing or unsuitable.
* **e3** keeps both runtime and fix verification unconfirmed.

Counts are capped at 10,000. Package names, versions, paths and advisory
IDs stay local. The reviewer can rank a relevant check and up to two
more steps, with all three evidence IDs. For example, an indirect path
can prompt a check of the direct parent's compatible releases. With an
unknown path the reviewer can suggest collecting the matching build graph.
DepReach writes the explanation from local phrases. Invalid replies have
no effect on the scan.

DepReach checks the saved SBOM, findings and open risks before making any
request, including findings beyond the review limit. It reconstructs paths
from the saved graph. In npm it checks package identities and installation
locations. The SBOM cannot verify the original dependency specifications.
Use original CI artifacts from a trusted source. Reports with applied
updates, delivery, isolated verification or reused inventories are excluded.
Use `--scope reachability` for reviewed calls and test observations.

For the GitHub Action set `ai-mode: preview` and `ai-scope: dependencies`.
The generator supports `depreach init . --autopilot --ai-preview --ai-scope dependencies`.
Only read-only scan jobs use this scope. Draft jobs keep their update
preview. The monitor needs no model or key.

## Review paths and test observations

Start with a trusted CI artifact from a Python or npm scan with
[reviewed evidence](CI.md#attach-reviewed-evidence). Preview the exact
request locally before enabling a model.

```bash
depreach explain reports/checked --scope reachability \
  --provider openai --model offline-preview --dry-run \
  --output reports/path-review.json --html reports/path-review.html
```

Use the finding number to look up the package in the original report.
DepReach checks the saved summary, inventory, open risks, findings and
per-installation evidence for consistency. Keep the originals in trusted
storage. These checks cannot authenticate the producer.

The three cited facts describe the static path, the observation in tests
and the limits of the assessment. The model sees only categories and
counts capped at 10,000. Package and function names, paths, source, hashes
and raw coverage stay local. For Python a positive count describes reported
function body lines. For npm it describes calls counted by V8. A zero applies
only to the supplied test run. Missing and inconclusive observations remain
separate states. Production execution, build identity and the conditions
in the advisory remain unverified.

The model can prioritize a check from a fixed list and suggest up to two
more. Every response must cite all three facts. DepReach generates the
displayed text locally and rejects free-form claims. The scan verdict and
eligibility for an update remain unchanged.

To preview the same request in a GitHub scan, add these inputs to the step
after preparing the trusted bundle.

```yaml
with:
  reviewed-evidence: ${{ runner.temp }}/review/bundle.json
  ai-mode: preview
  ai-scope: reachability
```

### Match a known fix to a reviewed call path

Use this offline check when a Python or npm scan has a reviewed static
path and you need to know which approved target matches an OSV fix link.
Start with a fresh, trusted, single-project CI report for a root
`requirements.txt` with pinned versions or `package-lock.json`. Use the
original local advisory snapshot and the sealed [reviewed evidence](CI.md#attach-reviewed-evidence)
from the same build. Obtain the manifest SHA-256 independently from the
trusted build. A digest supplied by the report cannot authenticate it.

With DepReach installed, supply separate absolute local paths and the
64-character lowercase manifest digest.

```bash
python -I -B -m scripts.reach_explain \
  --approved-fixes "$REPORT" --advisories "$SNAPSHOT" \
  --reachability-dir "$SEALED_DIRECTORY" --evidence-sha256 "$DIGEST"
```

For example, `{"status":"partial","positions":[[2,1,3]]}` refers to
finding 2 in `findings.json`, the first entry in its `component_refs`
and target 3 in `reviewed.json`. All positions start at one. Use those
positions only with the original inputs. The command returns up to
32 matches. A nonempty result always reports `partial`. An `empty` result
means no qualifying match was selected and tells you nothing about safety.

The match requires one exact typed OSV `FIX` URL, compatible advisory
identifiers, the installed package version, and a witness for that
installation and target. An npm catalog with competing references cannot
identify a unique target. A matching link never proves runtime impact.
The command makes no network or model request. It returns 4 for invalid
inputs. Keep the original CI result for the release gate.

## Explanations in GitHub Actions

Start with `depreach init . --ai-preview` in a trusted, revision-pinned
installation. Add `--autofix --daily` to preview verified update jobs too.
Or set `ai-mode: preview` on an existing scan step. Download the artifact
and inspect `ai-review.html` and `ai-review.json`. Preview uses the
`openai` request format by default and sends nothing to a model.

Live review requires a trusted manual or scheduled job on the default
branch of a GitHub.com repository. The following example is a step for
such a job. Replace the commit and model placeholders. Use a provider
secret dedicated to reviews. Keep that secret out of pull request jobs.
GitHub requires [explicit secret inputs for composite actions](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#secrets-context).

```yaml
- uses: akiracrying/DepReach@REVIEWED_COMMIT_SHA
  with:
    ai-mode: review
    ai-provider: openai
    ai-model: YOUR_MODEL_ID
    ai-key: ${{ secrets.DEPREACH_AI_KEY }}
```

Set `ai-provider` to `openai`, `deepseek` or `claude`. The default
`ai-scope` is `updates`. Choose `supply-chain` when a comparison with
`base-root` is available, or `reachability` for reviewed functions.
The explanation runs after the scan in a
separate process. The model receives structured evidence only. A model
response cannot request another operation or change the scan result.

Each invocation allows up to three requests, 24,000 total input characters,
500 output tokens per request and 1,500 reserved output tokens in total.
Budgets apply separately to each service job. The step allows 110 seconds
for the helper. The summary can be up to 32 MiB and each explanation
file up to 1 MiB. Live keys must contain 8 to 4,096 printable ASCII
characters without spaces. Provider billing depends on the selected
service and model.

The `ai-status` output can be `preview`, `completed`, `partial`,
`blocked` or `unavailable`. It is empty if the step did not run.
Model responses stay in the review files. The job summary shows the status.
Missing credentials, invalid responses and timeouts leave `exit-code`
and the original scan artifacts intact.

## Explain an npm lock change

This scope also covers pnpm v9. The pnpm request uses counts of version
declarations shared across importers and peer contexts. It has no install
script evidence. The response cannot choose the install script check.
An implicit tarball declaration does not identify a registry. Regenerate
older mixed reports that were produced before pnpm comparison support.

Start with a [base comparison](CI.md#review-npm-lock-changes-before-a-cve).
You can review a supply event even when there are no advisory matches.

```bash
depreach explain reports/review --scope supply-chain --provider openai \
  --model MODEL_ID --dry-run --output reports/change-preview.json
```

The command checks the stored digests of the comparison and the base
summary. Keep the whole report in a trusted artifact store. Hashes cannot
authenticate a replaced report if its summary was also replaced.
Each request covers one event. The model receives categories and
counts, including whether the versions match, comparison coverage and
the change policy outcome. Package identities, paths, URLs, hashes,
version strings, script text and raw diagnostics stay local.

The three JSON files (`summary.json`, `base/summary.json` and
`supply-chain.json`) must each fit in 32 MiB. An oversized report can
still be inspected locally. Lowering `--limit` reduces the number of
requests, but does not bypass validation of the whole comparison.

Use the one-based `event_index` in `supply-chain.json` and
`project_index` in `summary.json` to locate the original observations.
An explanation can suggest reviewing the source, inspecting install
hooks or independently verifying the artifact. It cannot change a
policy decision or establish that a package is malicious. Use the
same request budgets and explicit provider opt-in as for updates.

## Preview before sending

From C:/Projects/DepReach, choose new output paths:

```powershell
.\venv\Scripts\python.exe -m scripts.ai_review `
  --input reports/nodegoat-syntax-v1/vulnerabilities.json `
  --output reports/nodegoat-ai-request-preview.json `
  --provider openai --model YOUR_MODEL_ID --limit 2 --dry-run
```

This writes the exact endpoint and JSON request bodies without network calls or
credentials. `YOUR_MODEL_ID` is a placeholder: use an actual model ID available
in your provider account. No default model is silently selected.

The input contains bounded advisory text, package identity, static statuses,
mapped symbols, modeled paths, reasons and available patch provenance. Source
issues are summarized separately for blocking and nonblocking gaps. Only known
reason codes, counts and a recognized scope explanation are included for those
fields. Unknown reasons are grouped under `unknown_source_issue`. By default source
files are not opened. Common file/source/root fields and credential-like keys
are excluded from structured evidence. Existing reports can still contain
sensitive information in arbitrary prose: inspect the preview before sending
private-project evidence to a provider. `--include-code` explicitly adds bounded
old patch context and changed-line excerpts already present in the report.
The packet is capped at 48 KB, with explicit truncation/omission markers.

## Run a review

Set the selected provider's key in your process environment, then run:

```powershell
.\venv\Scripts\python.exe -m scripts.ai_review `
  --input reports/nodegoat-syntax-v1/vulnerabilities.json `
  --output reports/nodegoat-reviewed.json `
  --provider openai --model YOUR_MODEL_ID --limit 2 `
  --sbom reports/nodegoat-syntax-v1/sbom.json `
  --sarif reports/nodegoat-reviewed.sarif
```

| Provider flag | Environment variable | API |
| --- | --- | --- |
| openai | OPENAI_API_KEY | OpenAI Responses, JSON schema, store=false |
| deepseek | DEEPSEEK_API_KEY | DeepSeek Chat Completions, JSON mode |
| claude | ANTHROPIC_API_KEY | Anthropic Messages, version 2023-06-01 |

Change both `--provider` and `--model` to use another service. A normal install
already supplies requests; no provider SDK is required. After reinstalling this
checkout, `depreach-review` is also available as a console command.
The new code is in the current checkout; the previously published 0.2.0 package
does not yet contain this feature.

The command writes a new JSON file. `--sbom` also renders its HTML neighbor;
`--sarif` adds a separate SARIF export. Existing input/output files are not
overwritten. Re-reviewing a reviewed JSON appends another opinion, preserving
previous providers and the original static evidence.

Selection and request bounds:

- `--limit` defaults to five findings, maximum 100. Each selected finding causes
  at most one request, sequentially, without automatic retries.
- Repeat `--finding CVE_OR_GHSA` to select specific advisories; selection follows
  report order and is then capped by the limit.
- `--max-tokens` defaults to 1,600 output tokens per request, maximum 16,000.
- `--timeout` sets the read timeout (default 60 seconds); connect timeout is 10.
- Preview returns 0; add `--sbom` to also inspect a clearly labeled local HTML
  request preview. No provider is called in this mode. A completed review batch returns 0; provider/schema errors
  are retained per finding and return 3. These codes concern the review step,
  not the vulnerability status of the scanned application.

## Evidence contract

Each opinion is `supports_static`, `challenges_static` or
`insufficient_evidence`, with a summary, reasoning, cited evidence IDs and next
steps. References to nonexistent evidence IDs and uncited determinate opinions
are rejected. Provider refusal, malformed/truncated output, HTTP errors, timeout
and responses over 1 MB remain errors; they cannot become negative findings.

JSON records provider/model, timestamp, prompt version, input SHA256, bounded
input packet, token usage when available and the separate AI opinion. HTML
shows those opinions under a closed disclosure; SARIF keeps them in
`properties.aiReviews` beside unchanged static properties. Provider error
bodies and API keys are not saved. The code never executes model suggestions
or calls model tools. Evidence citations validate IDs, not the correctness of
the model's reasoning.

Provider contracts were checked against the official documentation:
[OpenAI structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses),
[DeepSeek JSON output](https://api-docs.deepseek.com/guides/json_mode/),
[Claude Messages](https://platform.claude.com/docs/en/api/messages).
Tests use mocked transports; live calls with user-supplied credentials have not
been verified in this checkpoint.

## Refresh an existing report without a scan or API

```powershell
.\venv\Scripts\python.exe -m scripts.html_report `
  --input reports/nodegoat-syntax-v1/vulnerabilities.json `
  --sbom reports/nodegoat-syntax-v1/sbom.json `
  --output reports/nodegoat-readable.html --project NodeGoat
```

The report starts with status counts and filterable findings. The package map
is closed initially and hides packages with no findings by default. Duplicate
installations of one package version share a node with an instance count.
At most 150 package groups are drawn; the package list retains all packages
with findings. Labels appear on hover/focus in crowded views. Star-shaped lines
show a package overview, not dependency edges or call paths. The list and table
remain usable when the optional D3 CDN is unavailable.

DOM checks (no network resources or target application code execute):

```powershell
npm install --prefix reports/report-dom-tools --ignore-scripts --no-audit --no-fund jsdom@26.1.0 d3@7.9.0
node tests/report_dom_check.cjs reports/report-readability-v1/report.html
```

The checks exercise search, combined filters, status counts, package selection,
graph limits and missing-CDN fallback. They do not establish visual quality at
a particular viewport. A browser visual check is still outstanding because the
in-app browser rejected local file URLs under its URL policy.


## Add current source excerpts with scan snapshot verification

Use `--include-code` together with repeatable `--source-root` arguments. Each
root must be explicitly selected and must match a root recorded in the scan's
`source_snapshot.inputs`. For example, preview the application caller context
from the saved Whoogle scan:

```powershell
.\venv\Scripts\python.exe -m scripts.ai_review `
  --input reports/whoogle-search/report-v4.10.json `
  --output reports/whoogle-source-preview.json `
  --provider openai --model YOUR_MODEL_ID --finding CVE-2023-32681 `
  --include-code --source-root tests_local/real_apps/whoogle-search `
  --sbom reports/whoogle-search/whoogle-search_sbom.json --dry-run
```

This selects the application source only. Dependency function references are
reported as `source_root_not_selected` until their exact source roots are also
selected. Select the Requests source used in this checkout by adding:

```powershell
--source-root data/7a3a92fc6c06f65dc69b3bd414d8b005de420a6cd7157b5e225e5783bbd7decc/requests-2.28.2
```

Choose the root from your own scan when using a different application or
version. A common parent such as `data/` does not authorize all descendants as
scan roots. The root must match the recorded root exactly. Relocated roots are
not guessed; produce a new scan if source paths have changed.

Before extracting excerpts, the tool captures the selected root's Python files
and recomputes the same relative-path/content digest used by the scanner.
Both hashing and snippets use those captured bytes. A new review batch reads
again; later changes during the current batch do not alter captured evidence.
This is not an atomic filesystem snapshot. The hash establishes agreement with
the supplied scan manifest, not independent authenticity of that manifest.

Changed roots, missing/ambiguous snapshot records, unsupported symbols, parse
failures and resource limits produce explicit `source_excerpt_issues`. A legacy
report without a source snapshot does not supply verified current-code excerpts.
Its existing patch evidence remains available with `--include-code`.
Files outside the selected roots are not opened for excerpts; traversal escapes
and source links outside a root are rejected. A selected root's excluded
Python tests follow the scan's recorded include_tests scope. Code in source
files is parsed but never imported or executed.

Each excerpt records its qualified symbol, role, relative path, original line
range and encoding, file SHA256, UTF-8 excerpt SHA256 and scan-root SHA256.
HTML previews and completed reviews show readable, escaped source disclosures
beside the raw evidence packet. Previews are explicitly labeled as not sent.
Small definitions are sent whole; larger ones use contiguous original lines
around the reported call/change site. Partial context is labeled explicitly.
Functions and classes are distinguished. Module-level calls use a labeled
line-context window. Repeated references share one excerpt with their roles
and reference lines retained. Scan-wide unresolved callers are labeled as
scan-wide diagnostics; they do not establish a path to a finding.

Bounds per review batch: at most eight selected roots, 5,000 Python files and
64 MB per root, 4 MB per file and 128 MB of captured source total. Per finding,
at most eight excerpts, each at most 40 lines and 1,800 characters, enter the
existing 48 KB request-packet budget. Absolute root/file paths are not added as
provider excerpt metadata; source text itself can contain local paths. Source text can contain secrets or private code:
inspect the exact dry-run request before sending it to the chosen provider.

Run the same command without `--dry-run`, with the selected provider's key and
an actual model ID, to request a second opinion. Use a new output filename.
The AI output includes the exact bounded evidence packet. HTML additionally
shows readable source disclosures with provenance, full/partial context and
file hashes, while retaining the raw request evidence for audit.
