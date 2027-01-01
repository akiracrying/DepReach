# Review an adapted upgrade offline

After the [isolated comparison](REPAIR_ADAPTATION.md), scan the disposable
candidate with `python -B -m scripts.ci output/candidate --offline --advisories db.json --releases releases.json --fail-on any -o fresh`.
Keep the original OSV and PyPI snapshots and target environment. Supply
the comparison keyword arguments as `checks` to
`scripts.repair_adaptation_rescan.eligible`, alongside `report` (fresh),
`advisories`, `releases`, a trusted fresh `run_id`, host receipt bytes
(`receipt`) and their independent `receipt_sha256`.

The exact JSON receipt fields are `schema` = `depreach.adaptation-rescan.v1`,
`attempt_id`, `run_id`, `scanned_on` (today in UTC, YYYY-MM-DD),
`review_sha256`, `snapshot_sha256`, `build_sha256`, `environment_sha256`
and `summary_sha256`. The host must authenticate the scan and prevent replay.

Pinned requirements retain partial coverage because transitive closure
is unproven. Only a successful observation with that sole limitation can
qualify for review. Incomplete runs and additional gaps are withheld.
The original risk stays open. No installed tree or runtime fix is proven.

Every declared affected copy must move to the proposed version. The
replayed inventory must match the proposed SBOM, retain unrelated pins
and preserve dependency evidence. Any new finding blocks review under
the mandatory `--fail-on any` policy. A changed advisory snapshot requires
a new authenticated comparison.

## Pending operator review

`scripts.repair_adaptation_handoff.handoff(**inputs)` accepts the same
rescan arguments. It replays the checks before returning fixed status
labels and SHA-256 fingerprints. No paths, code, diagnostics or run IDs
are exported. A refusal raises `ValueError`. A saved handoff does not
grant permission to apply or merge changes or close the original risk.
