# Diagnose a saved repair comparison

From a trusted DepReach checkout, point the command at the local directory of
one saved [CI preview](CI.md). Keep the export intact, including the project
directories. A single verification.json file cannot establish which changes
were checked.

~~~sh
python -m scripts.repair_diagnosis reports/preview
~~~

For example, a successful baseline followed by a failing candidate produces
this JSON on standard output.

~~~json
{
  "format": "depreach.repair_diagnosis",
  "schema_version": 1,
  "advisory_only": true,
  "scan_exit_code": 3,
  "before": "passed",
  "after": "failed",
  "diagnosis": "after_failed",
  "next_steps": [
    "Compare the failing candidate with the passing baseline in a private environment.",
    "Isolate the proposed changes and request a new paired check."
  ]
}
~~~

| Diagnosis | Meaning |
| --- | --- |
| `before_failed` | The baseline failed. The candidate was never tested. |
| `after_failed` | The candidate failed after a passing baseline. The cause remains unknown. |
| `incomplete` | Checks were absent or blocked. A timeout or changed test suite can prevent comparison even when no test failure was recorded. |
| `passed` | Both recorded checks passed under the selected checker. Coverage, remaining findings and deployment still need review. |
| `no_proposal` | No proposed change was recorded. Both check states are null. |
| `invalid_evidence` | The export is missing, inconsistent, unreadable or unsupported. Both check states and the scan exit code are null. |

The command exits with 0 for a valid diagnosis, 4 for invalid evidence and 2
for usage errors. Use the original CI result for policy. The diagnosis covers
the whole test run, so a joint failure cannot identify one responsible project.

The command uses the [repair review validator](../scripts/repair_rank.py)
and its supported preview formats, receipt checks and read limits (16 MiB per
file and 64 MiB per run). Supply trusted artifacts because these checks establish
internal consistency only. The command never executes the candidate, contacts
a provider, edits the report, changes scanner verdicts or grants approval.

## Optional AI review question

~~~sh
python -m scripts.repair_diagnosis reports/preview --review-brief
~~~

For the failing candidate above, the flag adds a `review_brief` string to the
same JSON object.

> What evidence could explain why the candidate failed after the baseline passed?

The question depends only on the validated diagnosis. A baseline failure
prompts investigation before testing the candidate. Incomplete checks prompt
a request for comparable evidence. Passing checks still require a rescan of
every affected installation. The field is absent for `no_proposal`,
`invalid_evidence` and all runs without the flag. Exit codes stay the same.

The command reads no extra files and accepts no custom prompt or model
response. If you choose to share the JSON with an AI reviewer, keep the
original artifacts private. The JSON omits paths, identifiers, commands,
source and logs.

## Offline example

To reproduce the comparisons offline with authored data and a mock runner,
run the following test from the checkout.

~~~sh
python -m pytest -q tests/test_repair_diagnosis.py
~~~
