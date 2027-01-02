# Python keyword adaptation

`scripts.python_keyword_migrate.discover(raw, module=..., function=...,
wrapper=..., old=...)` identifies a direct named argument on an explicitly
imported module, including a simple import alias. Inputs are bounded UTF-8
bytes. Positions use one-based lines and absolute zero-based byte ranges
with exclusive ends. The caller must independently verify package and file
identity. Syntax alone does not establish runtime binding or compatibility.

`rename(raw, new=..., **selector)` returns a byte string and original
edit positions. Only the keyword token changes. Reparsed syntax must
match the original tree with that label changed. Positional arguments,
spreads, duplicate labels and collisions are unsupported.
All 1 to 128 calls in the selected wrapper must match. One unsupported
site withholds the entire change. Other function bodies remain unchanged.

## Independent rule

`scripts.repair_keyword_rule.load_rule(raw, pin)` accepts at most 8 KiB
of independently pinned JSON. Use schema `depreach.python-keyword.v1`
and exactly `file`, `sha256`, `purl`, `target_purl`, `module`, `function`,
`wrapper`, `old`, `new` and `sites`. The two canonical PyPI URLs identify
the same distribution and a strict version increase. The root wrapper
source hash and exact positive site count are mandatory.

## Saved upgrade

`scripts.repair_keyword_rule.eligible` takes the same local arguments as
the [rename failure check](REPAIR_ADAPTATION.md) plus trusted `project_id`
and `attempt_id`. Use the keyword rule and failure schema
`depreach.keyword-failure.v1` with both IDs added to the authenticated
receipt. The original snapshots, verification and exact proposal must
replay. Diagnostic text cannot select an edit.

## Independent local approval

`scripts.repair_keyword_selection.select` takes the eligibility arguments
with a failure file path instead of receipt bytes. Replace the recipe and
its pin with ordered external `recipes`, a `catalog` path and trusted
`catalog_sha256`. Use schema `depreach.keyword-approvals.v1` with 1 to 12
`rules` in recipe order, each containing `project_id`, `attempt_id`,
`failure_sha256`, `rule_sha256` and `approved` true. Exactly one entry
may authorize the attempt. The host authenticates the catalog separately.

## Local preview

```sh
python -B -m scripts.repair_keyword_preview --root original --run saved-ci \
  --revision "$REVISION" --upgraded proposed.txt --project-id sample --attempt-id trial-1 \
  --failure failure.json --failure-sha256 "$FAILURE_SHA256" \
  --catalog catalog.json --catalog-sha256 "$CATALOG_SHA256" --recipe keyword.json
```

The default prints only status, change class and site count. Append
`--show-diff` for a sensitive local view of both changes. Invalid inputs
exit 1 and argument errors exit 2 with empty standard output.

Append `--destination fresh-output` instead of the diff option to stage
a separate `candidate/` and sensitive `review.json`. Use a private parent
outside the input trees. The complete candidate must reproduce the failed
upgrade when only the wrapper change is reversed. The host must prevent
concurrent edits. The command never applies changes or executes code.

## Regression declaration

`scripts.repair_keyword_checks.regression(inputs, destination)` returns
canonical JSON bytes for one declarative case containing the module,
receiver, function, wrapper and old and new labels. Each argument
expression is fingerprinted without publishing the expression. Both
snapshots must agree. `validate_case` reconstructs the declaration and
compares exact bytes. This check does not evaluate expressions.

## Isolated checks

`scripts.repair_keyword_checks.compare_results` uses the
[four independent receipt pairs](REPAIR_ADAPTATION.md) with schema
`depreach.keyword-check.v1`, the keyword selection options as `inputs`
and the SHA-256 of the regression declaration. The trusted host supplies
the exact environment, distinct build pins, original count and suite hash.
Both baseline fields must match when recorded. The regression and suite
must be distinct. Missing, skipped or failed checks withhold review.
Only the host can authenticate execution and prevent attempt reuse.

## Repeat the offline scan

Use `scripts.repair_keyword_checks.eligible` with the same arguments
and strict [offline scan policy](REPAIR_ADAPTATION_REVIEW.md). The host
receipt uses `depreach.keyword-rescan.v1` with additional `installed_sha256`.
Set it to null when no installed evidence is available. Otherwise supply
`installed` as an independent bytes and pin pair. The JSON must contain
`schema` = `depreach.keyword-installed.v1`, `run_id`, `build_sha256`,
`snapshot_sha256` and sorted `packages` for the scoped pins. An extra
affected copy blocks review. Transitive completeness remains unproven.

Independent sibling calls are supported. A selected call nested in the
argument of another selected site would change its expression and is
rejected before preview and staging.

## Pending review

`scripts.repair_keyword_review.owner_packet(**inputs)` requires the full
rescan arguments. It returns fixed labels, a bounded site count and
evidence fingerprints. The original failed diagnosis and open risk are
retained. Operator approval and merge remain pending.

## Operator comparison and handoff

Run `python -B -m scripts.repair_keyword_review compare` or use `handoff`
for the complete pending packet. Supply the same selection flags as the
preview, plus `--destination`, `--report`, `--advisories`, `--releases`,
`--evidence-dir` and independently trusted `--host-sha256`.

Keep the host directory separate. Its `host.json` contains `attempt_id`,
`environment_sha256`, `suite_sha256`, `tests`, `original_build_sha256`,
`adapted_build_sha256`, `run_id` and `pins`. Pins map the stems of
`original_suite.json`, `original_regression.json`, `adapted_suite.json`,
`adapted_regression.json`, `receipt.json` and optional `installed.json`
to their SHA-256 values. Keep files immutable during validation.
Rehearse both modes with synthetic receipts using
`python -B -m pytest -p no:cacheprovider -q tests/test_repair_keyword_review.py -k offline_review`.

## Recorded suggestions

`scripts.repair_keyword_suggestion.request` uses the
[separate opt-in grant](REPAIR_ADAPTATION_SUGGESTION.md) with schema
`depreach.keyword-permission.v1`, adding `function` and `sites`. Here
`old` names the keyword. Permission covers the package pair, function,
wrapper and old label. No source or diagnostics leave the reader.
Use the same canonical encoding and recorded response interface with
schema `depreach.keyword-suggestion.v1`. Only a single replacement
identifier is accepted, pending independent review.

`approved_preview(approval=..., allow_local_diff=True, **evidence)` accepts
the independent keyword selection arguments and recorded suggestion.
Only an exact match returns the sensitive paired diff from the catalog.
The suggestion itself cannot authorize staging or serve as a rule.

## Complete offline rehearsal

From the checkout root with the development environment active, run

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_repair_keyword_workflow.py
python -B -m scripts.repair_keyword_preview --help
python -B -m scripts.repair_keyword_review --help
```

The example records a synthetic baseline and failed upgrade, blocks
an ambiguous authorization, stages an approved keyword change and
replays a fresh offline scan. It verifies the original bytes and diagnosis
and blocks a failed regression. The runner, builds, permissions and
receipt authentication are simulated. No target code runs. The successful
path leaves owner review pending. A real operator must authenticate
execution, inspect the edits and assess the unresolved coverage gap.
