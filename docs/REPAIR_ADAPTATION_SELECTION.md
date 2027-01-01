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
