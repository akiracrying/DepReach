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

## Operator command and offline walkthrough

From the trusted checkout run
`python -B -m pytest -p no:cacheprovider -q tests/test_repair_adaptation_preview.py -k walkthrough`.
The example creates disposable inputs, simulates a passing baseline and
failed upgrade, stages one reviewed rename and supplies simulated passing
isolated records. It scans the copy offline and exercises the command.
The host pins in this demonstration are simulated.

```sh
python -B -m scripts.repair_adaptation_preview \
  --root original --run saved-ci --destination output --report fresh \
  --recipe rename.json --upgraded proposed-requirements.txt --failure failure.json \
  --advisories db.json --releases releases.json --receipt receipt.json \
  --original-suite original_suite.json --original-regression original_regression.json \
  --adapted-suite adapted_suite.json --adapted-regression adapted_regression.json \
  --manifest host.json --manifest-sha256 "$TRUSTED_HOST_SHA256"
```

All files must be separate and outside the four directories. Authenticate
the exact host JSON bytes independently. Required keys are `revision`,
`run_id`, `attempt_id`, `environment_sha256`, `suite_sha256`, `tests`,
`original_build_sha256`, `adapted_build_sha256` and `pins`. The latter
maps each of the ten evidence file options (without leading dashes,
using underscores) to its exact SHA-256. Success prints the sanitized
handoff JSON. Unreliable inputs exit 1 and invalid arguments exit 2 with
empty standard output.

## Sensitive local inspection

Append `--show-diff` once for a trusted local reviewer. After replaying
the handoff, the command prints only the paired unified diffs for
`requirements.txt` and the selected wrapper. Keep this output away from
shared logs because even unchanged context can contain private text.

Each side must be printable UTF-8 with tabs and LF or CRLF line endings,
a final newline, at most 4,096 lines and at most 256 KiB. The proposal JSON
must fit in 8 KiB. A failed check withholds both diffs. The command never
applies a patch or grants approval.

When the original verification records a baseline suite, the host count
and suite fingerprint must match both recorded fields. Partial metadata
is rejected. Custom images without either field still require independent
host pins and distinct suite and regression identities.

The fresh scan must be a plain observation with exactly the recomputed
project inventory and policy fields. Additional verification, migration
or supply-chain modes are unsupported, even with a renewed host receipt.
The fresh plan and proposal must match the recomputed no-change CI
artifacts, including the original JSON formatting (LF or CRLF).

Keep the original, candidate, trusted catalog and scan artifacts immutable
throughout review and staging. Final checks detect observed drift but do
not provide an atomic snapshot across files. The trusted host must prevent
concurrent edits, directory replacement and changes after validation.
