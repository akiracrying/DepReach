# Review a failed Python upgrade offline

`scripts.repair_adaptation.eligible(**inputs)` reads an unchanged original
project (`root`), a separate CI export (`run`), the proposed requirements
file (`upgraded`) and an external migration recipe (`recipe`). Supply a
trusted lowercase Git revision (40 or 64 hex digits), an independently
reviewed `rule_sha256`, host receipt bytes (`failure`) and their independent
`failure_sha256`. All pins are lowercase SHA-256 of exact bytes.

The receipt is a JSON object with exactly these fields:

- `schema` = `depreach.rename-failure.v1`, `revision`, `diagnosis` = `after_failed`
- `summary_sha256`, `verification_sha256`, `proposal_sha256` for the saved CI files
- `baseline_sha256` and `failed_sha256` for the isolated before and after snapshots
- `rule_sha256`, `source_sha256` for the rule and wrapper, and exact `purl` and `target_purl`

Only one root pinned requirements proposal is supported. A passing baseline
and failed upgrade allow evaluating a reviewed rename. They do not establish
the cause. Missing or inconclusive evidence returns false. Never infer a
rule from logs or trust pins supplied by the scanned project.

## Stage one adaptation

Call `export(destination=fresh_path, **inputs)` with the same evidence.
Use a trusted private parent outside both input trees. The new directory
contains a separate upgraded `candidate/` and a sensitive `review.json`
with the exact byte range and replacement. Reversing the single edit
must reproduce the failed snapshot, including the original test suite.
Multiple calls, ambiguous bindings and excluded entries are unsupported.
A refusal raises `ValueError`. Nothing is executed, applied or approved.
