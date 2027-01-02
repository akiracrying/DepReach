# Local repair assistant

Use `scripts.repair_assistant.assistant` with one immutable, independently authenticated selection. Supply either protection inputs for the [temporary restriction](PROTECTION_PROPOSAL.md) or upgrade inputs for a permitted single Python call rename after a failed dependency upgrade. The host retains the original verdict. Neither path applies a change.

Supply project, finding and report_sha256 separately. Use the scoped project key for a mitigation or the granted project ID for an upgrade. Only the matching advisory or verified upgrade finding is eligible. A stale report cannot establish that no patch exists.

Python only. A later host approval catalog must select one rule for the same project, attempt, failure, wrapper and snapshots. The original pre-approval grant does not authorize staging.

`request` returns the exact canonical JSON bytes (at most 4,096). Metadata is the default. Only the reviewed protection wrapper permits explicit include_source=True. Rename permission covers the selected symbols and package identities only.

`dispatch` needs independent approval of the exact request SHA-256 and a trusted local callback accepting (bytes, timeout_ms). One call is allowed at a time. Responses are capped at 64 or 8,192 bytes respectively. Waiting is bounded to 1–5,000 ms. Timeout discards late results but cannot kill a Python thread. The adapter must enforce cancellation and bound its own resources. No transport is included.

`parse` permits only the existing recorded byte-limit choice or a request-bound rename identifier. The host chooses the recorded response for this selection. Commands, extra verdict fields and model-authored tests are rejected.

`preview` compares exact wrapper fingerprints and states the independently required regression behavior. Local include_diff=True exposes source context only to the reviewer. Test code, report files, logs and credentials are excluded from both requests.

`stage` is separate and requires confirm=True, a fresh destination below a private disposable parent and independent approval. Supply both protection decisions or a rename catalog matching the exact suggestion. No operation overwrites an existing destination.

`checks` inspects suite and regression receipts in order on both sides. A failed control names the first condition to verify. A cross-record mismatch requires receipt verification. Only the complete host verifier can return passed. Suite coverage is limited to the independently pinned tests.

`status` retains the mitigation deadline and upstream check. An authenticated upgrade rescan covers only declared pins in a disposable candidate. Confirm actual installation and deployment separately. Neither successful suite closes the original finding.

`rollback` binds the historical project, advisory and summary digest to the archived packet and existing cleanup preview. Every installation must be accounted for. A clean inverse only requests removal approval. Missing evidence or changed source keeps the guard.

`summary` gives fixed labels for model contribution, deterministic fallback, staged evidence, independent results and the next missing check. Staging stays unverified until the export and receipts agree. No free-form response enters this view.

`command(case=..., provider=..., approved_sha256=...)` prints one JSON summary and returns 0 for a supported suggestion or 1 for unavailable credentials, timeout, malformed data, abstention or unsupported evidence. The host omits the callback when credentials are missing. This exit is separate from the saved scanner result.

`decline` ends the current suggestion without authorizing any action. The journey tests compare that path with separately authorized fixture histories. The cleanup path belongs to an earlier application of the same guard. A rename has no temporary guard to remove.

## Reproduce both workflows

From the checkout root with the development environment active, run these offline commands.

```sh
python -B -m pytest -p no:cacheprovider -q -s tests/test_repair_assistant.py -k journey
python -B -m pytest -p no:cacheprovider -q -s tests/test_repair_assistant.py -k test_command
```

The first prints two step lists. In the temporary case the recorded selector duplicates the local rule. The disposable wrapper forwards 4,096 bytes and rejects 4,097 bytes before the call. After separately verified upgrades of both services, the inverse still needs approval. In the failed upgrade case the suggestion changes demo.old(text) to demo.new(text) alongside the reviewed Demo upgrade from 1.2.0 to 1.3.0. Passing checks and a fresh candidate scan still require human review and installation verification.

The second exercises the local callback and checks sanitized JSON and exit codes. Provider replies, credentials availability, host trust, test isolation and approval receipts are simulated. The staged copies and offline scans use authored fixtures. No project code runs. No scanner verdict, report schema or default policy changes. Live provider integration, real runner evidence, independent review, hosted validation and deployment remain separate.

## Offline npm triage

Use `scripts.repair_assistant_npm.select` with report, independently trusted report_sha256 of summary.json, project artifact key, exact component reference and finding ID. A package version alone cannot distinguish installed copies. Use the CI inventory and matching saved findings from one immutable scan.

`provenance` reconstructs the path from the saved SBOM graph and compares it with the scanner path. A direct dependency, an immediate parent and an affected function call are separate facts. Even an observed call into a parent does not establish a call into the affected function.

Compare selected and alternate incoming parents for each step. An alternate edge may be a back edge. Omitted parents, missing paths or incomplete lock trees require more evidence.

`availability` rebuilds the plan from pinned findings. A release hint alone is insufficient. Supply planner as independently authenticated JSON bytes and SHA-256 binding report_sha256, project, proposal_sha256 and lock_sha256 from one run. The inventory fingerprint covers additional inputs and cannot substitute for the lock digest. Registry metadata does not establish compatibility. Only an explicit active host no-fix attestation can establish that status. Missing versions stay unknown.

`recommend` prioritizes missing paths and lookups. A bound proposal permits review of the planner's lock-only or parent batch option, never automatic application. Otherwise compare alternate parents or check the published hint.

`copies` lists other affected project and installation references for the same npm package and advisory, including other versions. Multiple parents of a single installation count once. Partial coverage cannot establish that no more copies exist.

`request` produces an anonymous ranking preview for the selected project finding using the dependency guidance grammar. It includes bounded path and hint counts for that finding, including sibling copies. It carries no identifiers, package names, source or paths. Unsupported call evidence withholds the request.

`rank` uses the same approved local callback with a 1,024-byte response limit. Only existing check IDs may be ranked. Missing or invalid advice leaves the independent recommendation unchanged.

`card` is a local reviewer view. It shows the selected installation, evidence gaps, other affected copies, update status and next action separately from optional rankings. Do not send this identified card to a provider.

The offline module reads saved scanner JSON only. Exit 0 means the view was available. Exit 1 means evidence was withheld. Neither installs packages or replaces the scanner exit code.

### Operator commands

From the repository root in the development environment, substitute a trusted report directory and its independently supplied summary digest. Use the project artifact key from the first command and the exact component_refs entry and cve from its matching findings.json row. Quote the component reference as a single argument.

```sh
python -B -m scripts.repair_assistant_npm REPORT SUMMARY_SHA256
python -B -m scripts.repair_assistant_npm REPORT SUMMARY_SHA256 PROJECT "COMPONENT_REF" FINDING
```

These commands read an immutable CI export with saved inventory, risks and findings. They do not consume unpinned plan files. The CLI has no ranking callback or independent planner binding, so a published hint stays a hint. Use the callable API for those optional host inputs.

Before considering a hosted repair, independently verify project and revision, the original package manifest and lock, advisory freshness, registry release metadata, archive integrity, all dependency constraints and all affected copies. Review the exact candidate diff and require isolated baseline and candidate tests, a fresh complete rescan, independent owner approval and hosted CI evidence. Verify deployment separately. The local exercises install nothing and authorize no changes.

## Compare two npm reports

Use `scripts.repair_assistant_compare.compare` with before (the exact npm selection) and after (report, report_sha256, project). The same manifest and target settings are required. A matching installation slot and package identity can link versions. Removal, relocation or replacement of a slot never proves that an affected copy was repaired.

An exact positive match stays affected. A negative result requires complete comparable inventories, matching offline OSV snapshot evidence, a resolved path and an independent range replay. Unaffected applies only to this slot, advisory and snapshot. Missing evidence stays unknown.

Remaining chains span all npm projects in the second report for the matching package and advisory aliases. Up to 32 distinct installation paths are displayed. Check the omitted count and inventory coverage before interpreting the total.

An unrelated maintenance label requires unchanged edges and a still-affected selection with version changes outside its package and all incoming ancestors. Review the selected dependency separately.

The compact version comparison shows the selected package and up to 16 incoming parent slots. Check same_package before interpreting a parent version transition. Missing sides stay null. Registry URLs, logs and advisory descriptions are excluded.

Without supplied application test evidence the assistant reports not_run. For independent receipts, the host pins the exact pair, installation, advisory, original and candidate source digests, suite and environment in scope. Each authenticated side binds its source and inventory digest to that scope. Only equal nonzero test counts, no skips and a passing baseline can establish a candidate result.

An authenticated failed upgrade requires investigation. Complete incomplete comparisons before deciding whether the advisory remains. With an unchanged finding and no known candidate, review temporary controls while checking upstream. This does not establish that no fix exists.

No active mitigation is inferred from npm inventory. If one exists, retain it while any affected copy remains or verification is incomplete. Even a clean comparison with passing receipts requires a separate supported cleanup verifier and owner approval. The existing Python inverse verifier cannot authorize npm changes.

```sh
python -B -m scripts.repair_assistant_compare BEFORE BEFORE_SHA256 OLD_PROJECT "COMPONENT_REF" FINDING AFTER AFTER_SHA256 NEW_PROJECT
```

Supply immutable report directories and independent summary digests. The CLI has no host test receipts. Exit 0 means the comparison is readable, including cases with unknown results. Exit 1 means withheld. Read the status and remaining chains before making a decision.

A missing or replaced previously affected slot counts as unaccounted even if the selected slot now looks clean. Host test evidence also requires observed, the independently current (original_source, candidate_source) digest tuple. Omission or drift withholds the result.

### Local verification and hosted acceptance

Run the assistant suite from the checkout root in the development environment.

```sh
python -B -m pytest -p no:cacheprovider -q -rs tests/test_repair_assistant_compare.py tests/test_repair_assistant_npm.py tests/test_repair_assistant.py
```

The authored npm scan starts with two copies of one finding. Moving the nested copy from 1.0.0 to 1.1.0 leaves one affected root copy. The finding count stays at one. A move to 1.0.1 remains affected. A missing advisory snapshot or unaccounted copy cannot establish a complete repair. The command never installs dependencies, creates a draft or applies an update.

Hosted acceptance still requires the exact build, a trusted original and candidate revision, independent artifact pins, the real job output and comparison with displayed report counts and paths. Review application results, omitted or unresolved copies and the next step separately. A clean disposable comparison alone does not establish a deployed repair.

Paired scans must cover the same project directory. Matching package versions in the second inventory are checked against the selected advisory even if the second report omits a finding. Unconfirmed counts include unresolved or contradictory matches. A null count means that coverage could not be established, including comparisons beyond 256 distinct versions.

### Integration checklist

Keep the npm reader, comparison module, corresponding tests and this guide together. They use the existing scanner output and shared local callback. No change to scan policy, report schema, installation or deployment is required. Review the saved-report reader and comparator together before exposing either through a job.

For a reproducible control, run the CLI scan and paired-report cases from the repository root.

```sh
python -B -m pytest -p no:cacheprovider -q -rs tests/test_repair_assistant_npm.py tests/test_repair_assistant_compare.py -k "cli_scan or directory_scope or missing_sibling_finding or remaining"
```

Record the exact build identifier and baseline separately from the input report digests. Check that the selected slot, other affected chains, advisory identity and coverage agree with the inventory and visible report. Cross-directory comparisons must be withheld. An omitted affected sibling must require completion of the comparison. Retain the original scanner result, independent application test evidence and residual risk. If paired reports or a matching advisory are unavailable, leave that scenario unverified.

## Versioned npm reviewer summary

`scripts.repair_assistant_journey.decision` returns `depreach.npm-review.v1`. Sources are ordered original and candidate summary SHA-256 values. The binding covers both report and inventory digests, project keys, component and finding. Selected identities and affected slots use SHA-256 of compact sorted JSON for local correlation. Treat these stable pseudonyms as linkable. Paths, names and raw response text are excluded.

Parents lists changed incoming slots and the omitted count. Partial means the selected copy no longer matches but others do. Set show_parents=True only for local display of names from recorded incoming edges. A simultaneous parent change does not establish causation.

Ancestry compares all recorded incoming edges and package identities back to the root. Changed ancestry needs fresh review even at a stable slot. Incomplete, replaced and missing paths cannot inherit a prior verification.

After a verified failure, require a trusted original snapshot receipt bound to this pair, original report, inventory and baseline source digest. Recreate that baseline only in a disposable location and rerun the original suite. The assistant provides guidance only. It never restores a checkout.

A failed npm upgrade reports unsupported_npm_wrapper. The journey command cannot edit npm wrappers. A separate local CommonJS helper is described below. The separate adaptation entry point accepts only the existing Python failure, grant and approved catalog for that same selection. It returns a rule fingerprint for review without generating a patch.

Availability uses the current finding. Only the active host policy can attest no upstream fix. A separately authenticated npm-availability record identifies lookup failure or an incompatible candidate for the bound pair and candidate PURL. The assistant does not perform registry lookups.

An optional independently pinned npm control proposal binds one selection, proposal digest and UTC review date. Only manual review is supported for npm. The host must also verify current policy, proposal contents and owner authority. The Python byte guard cannot be applied to JavaScript.

The cleanup checklist requires a verified update, comparable ancestry, all affected copies accounted for, passing fresh tests and a matching host observation of the original wrapper. Even review_inverse leaves the inverse check, independent rescan and owner approval outstanding.

```sh
python -B -m scripts.repair_assistant_journey BEFORE BEFORE_SHA256 OLD_PROJECT "COMPONENT_REF" FINDING AFTER AFTER_SHA256 NEW_PROJECT [INPUTS INPUTS_SHA256]
```

The versioned JSON goes to stdout and a short operator note to stderr. Optional inputs are a host-pinned UTF-8 JSON object up to 8,192 bytes with schema depreach.npm-inputs.v1. Supply each update, registry, snapshot, wrapper or protection record as [exact JSON string, SHA-256]. The evidence object contains scope, original and candidate pairs and observed as two independent current source digests. Never derive trusted pins from untrusted files.

### Consumer contract and offline examples

Use the project artifact key such as `project-0001`, the complete component ref such as `npm-instance:node_modules/@example/lib` and the selected advisory ID. Exit 1 with empty stdout means withhold the review. Exit 0 means the decision was computed. Keep unknown fields out of host records. The following record names are relative to the `depreach.` schema prefix. Each includes schema and binding.

| Input | Schema | Additional required fields |
| --- | --- | --- |
| update | npm-update.v1 | original, candidate (exact PURLs) |
| snapshot | original-snapshot.v1 | report, source, inventory (baseline digests) |
| registry | npm-availability.v1 | purl, outcome (registry_lookup_failed or incompatible_candidate) |
| protection | npm-control.v1 | component, finding, proposal_sha256, review_by (UTC date within active policy), decision (review_only) |
| wrapper | wrapper-observation.v1 | expected, observed (independently verified wrapper digests) |

Compute binding as SHA-256 of UTF-8 Python `json.dumps(scope, sort_keys=True, separators=(",", ":"))` over exactly before, after (summary digests), original_project, candidate_project, original_input, candidate_input (inventory digests), component and finding. Runner scope adds original_source, candidate_source, suite and environment digests to these eight fields. Both runner records contain scope_sha256 (digest of the exact scope bytes), side (original or candidate), source_sha256, input_sha256, status (passed or failed), exit_code (0 or 1), tests (same positive count) and skipped (0). The host verifies identity, freshness and the two observed source digests independently of submitted results.

Read schema, sources, binding, selected, affected_slots, remaining, limits, parents, ancestry, update, tests, rescan, availability, recovery, adaptation, protection, cleanup, next_check, risk and change_authorized separately. Remaining includes affected, omitted, coverage, unaccounted and unconfirmed. Null unconfirmed means the check was inconclusive. An unchanged selected PURL with matched inventory evidence yields update=unchanged. Never infer closure from exit status, a clean selected slot or review_inverse.

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_repair_assistant_journey.py -k "cli_scans or sibling_paths or unchanged"
```

The authored maintenance example yields review_selected_dependency. Updating just the nested copy yields review_remaining_copies. A disconnected sibling keeps cleanup at retain. A stale report pin produces no decision. For hosted acceptance record the actual build, baseline, one job, paired JSON and visible report, independent test outcome and remaining copies. A missing scenario stays unverified.

## Local CommonJS method review

The Python module `scripts.repair_assistant_commonjs` handles one operation. An upgrade of a direct npm dependency at the same root slot breaks a method call. The host supplies pinned offline reports, matching update and ancestry, a passing baseline, a failed candidate suite, a separate missing-method diagnosis and an independently approved method mapping. The module requires a strictly higher SemVer and a complete direct installation path. It checks the exact wrapper bytes and the JavaScript syntax tree.

For example, the root file `wrapper.cjs` must match this shape exactly, including LF endings and a final newline.

```js
const lib = require("@example/lib");
module.exports = function wrap(value) {
  return lib.old(value);
};
```

Only the property name can change, for example from `old` to `modern`. A different import, nested slot, changed argument list, extra call, computed property, alternate formatting or stale approval prevents export. No model or package runs. The helper cannot determine API equivalence or prove that a new method exists.

1. Use `review` to check the diagnosis and `preview` to compare the approved mapping. Supply independent host records as pairs of exact JSON bytes and trusted SHA-256. A digest supplied by the respondent cannot establish authorization.
2. Pass `select` a recorded UTF-8 response of at most 8,192 bytes with exactly `{"schema":"depreach.npm-method-choice.v1","choice":"rename_method","mapping_sha256":"<approved rule SHA-256>"}`. The response can only reference the approved rule. Extra fields, duplicate keys and free-form code are rejected.
3. Obtain `approval_request`. Two distinct authenticated actors, `wrapper_owner` and `regression_reviewer`, must supply separate `approve_stage` decisions over the request digest. It covers the approved mapping, response and both wrapper digests. Call `stage` with these decisions and explicit `confirm=True`. Missing confirmation or a missing role leaves at most a preview. Invalid decisions are refused. Use a fresh destination in a private host-controlled parent outside the project and reports. The sole export is `candidate.cjs`. Nothing is applied to the project.
4. Use `checks` with independent original and adapted regression records, the regression digest and observed full snapshot digests. The host authenticates the isolated runner, freshness, environment, exact inventories and snapshot contents. The adapted snapshot must differ from both the original and the failed upgrade. The helper rechecks wrapper bytes and compares both passing records against the request, environment, inventory and snapshot for each side. Missing, skipped, failed or mismatched evidence withholds the result.

Even a passing regression retains the original finding and open risk. Run the full suite separately and obtain an eligible independent rescan of the adapted project covering all copies. Updating a direct copy can leave a nested one affected. This helper neither runs those checks nor closes findings.

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_repair_assistant_commonjs.py
```

The tests use scanner reports generated offline from authored manifests and synthetic runner records. They exercise the approved export, incompatible signatures, different imports, remaining copies, downgrades and altered evidence. The import test changes the require target. It does not exercise an npm: alias in the lockfile. Hosted execution and live application behavior remain unverified.
