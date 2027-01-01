# Select an approved adaptation offline

Call `scripts.repair_adaptation_selection.preview(**inputs)` with the
[authenticated failure and independently approved rule](REPAIR_ADAPTATION.md).
It reconstructs one proposed rename in memory. An eligible preview reports
`after_failed` and suggests staging for isolated checks. A refusal asks for
evidence review without exposing supplied text. Neither response establishes
why the upgrade failed or how an adapted build would behave. The original
risk stays open.

## Local approval list

`select` takes trusted `project_id` and `attempt_id`, the original
`failure_inputs` without recipe or rule pin, ordered external `recipes`,
and independent `catalog` bytes and `catalog_sha256`. The catalog is at
most 8 KiB with schema `depreach.rename-approvals.v1` and a `rules` array
of 1 to 12 objects. Each contains exactly `project_id`, `attempt_id`,
`failure_sha256`, `rule_sha256` and `approved` (true). The host supplies
the paths separately in the same order. Only one authorization may match
the project, attempt and exact failure receipt. The receipt binds the
package pair and specific wrapper through the reviewed rule digest.
Ambiguous or unsupported selections raise `ValueError`.

## Operator preview

```sh
python -B -m scripts.repair_adaptation_selection \
  --root original --run saved-ci --revision "$REVISION" --upgraded proposed-requirements.txt \
  --failure failure.json --failure-sha256 "$FAILURE_SHA256" \
  --project-id demo --attempt-id trial-1 --catalog approved.json \
  --catalog-sha256 "$CATALOG_SHA256" --recipe rename.json
```

Repeat `--recipe` in catalog order. Preview writes nothing. Append
`--destination attempt-trial-1` to stage the candidate once. The only
allowed destination is the fresh sibling `attempt-<attempt_id>` beside
the trusted catalog. Use a private, stable host directory. The host must
authenticate approvals, serialize attempts, prevent reuse across moved
or deleted directories and perform testing in isolation. The command
never runs supplied code.

## Compare the attempt

`scripts.repair_adaptation_report.compare(selected=..., verification=...)`
accepts the selection command options and the [review command options](REPAIR_ADAPTATION_REVIEW.md)
as dictionaries. Replace option dashes with underscores, omit leading
dashes and supply `recipe` as a list for selection only. Both commands
must use the same local attempt and approved inputs.

Omit verification to inspect `no_change` (no candidate directory) or
`pending_verification` (an intact candidate). Only a replay of the pinned
manifest, isolated results and fresh scan returns `comparison_passed`.
Invalid evidence raises `ValueError`. Operator approval remains pending.

## Markdown review

`scripts.repair_adaptation_report.markdown(selected=..., verification=...)`
returns a short English Markdown string for a verified comparison. It
rereads the evidence on every call. Incomplete or stale input raises
`ValueError`. The caller controls where to display the review. The
function writes no files and grants no approval.

## Run the complete disposable walkthrough

From the repository root with the development environment active, run

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_repair_adaptation_workflow.py
```

1. The fixture records an authored failed upgrade with a three-test
   passing baseline. It simulates container transport with inert inputs.
2. An unapproved attempt is blocked. The approved command previews a
   single rename, then stages it in a fresh directory.
3. The demonstration host supplies simulated approval, build identities,
   isolated suite and regression receipts, scan receipt and trusted pins.
   The dependency scan itself runs offline on the staged copy.
4. The review command verifies the evidence and the example prints the
   Markdown report. It checks the original project and saved CI files
   byte for byte and confirms the scanner diagnosis remains unchanged.

The rehearsal never executes the candidate. Replace simulated evidence
with authenticated isolated host results for actual operator review.
