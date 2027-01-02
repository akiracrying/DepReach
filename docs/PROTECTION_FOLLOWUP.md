# Temporary byte-limit follow-up

Use immutable local evidence from an authorized host. Each pair is exact JSON bytes and an independently trusted lowercase SHA-256 digest. The host authenticates the issuer, owner authority, project scope and latest decision before assessment. A hash supplied by the file itself cannot establish any of these.

Call `scripts.protection_followup.decision(packet, approval=None)` with the archived forward owner packet. A decision has exactly `schema` (`depreach.protection-decision.v1`), `packet_sha256` and `decision` (`approved` or `rejected`). Omission means pending. The packet binds the owner, installation, rule and change. Output uses the project number and a short review fingerprint. Every decision leaves risk open and deployment unconfirmed.

`application(packet, approval, receipt=..., after_suite=..., observed_sha256=...)` takes an independently authenticated receipt pair with schema `depreach.protection-application.v1`, approval_sha256, scope_sha256, candidate_sha256 and snapshot_sha256. Supply the archived after-suite bytes and a trusted fresh installed tree fingerprint using the isolated runner snapshot convention. Omit all three keywords for missing evidence. A stale receipt or observed drift leaves coverage unverified. Even verified coverage applies only to the selected installation. A merge alone supplies no receipt.

Pass the same arguments by name to `assess` with an explicit trusted `evaluated_at` datetime in UTC. As in the mitigation policy, review_by is inclusive. Protection is due throughout that UTC date and expired the next day. Only a verified receipt can be active. A missing timezone or a non-UTC clock is invalid. No date is extended automatically.

`upstream(packet, scope=..., prior_report=..., latest=...)` rechecks the archived scope bytes and pinned offline report for the reviewed installation. Supply the latest authenticated OSV snapshot pair for that target environment. The original PURL must still match the advisory. Missing or inconclusive evidence is unavailable. A documented stable candidate must also clear the local advisory lookup. It is a version hint only. Check distribution availability, compatibility and the installed copies separately.

`copies` additionally takes root, source, current_report, current_sha256, scanned_on and evaluated_at. The host authenticates the scan date, summary digest, source location and target. Use at most 16 uv.lock projects. Inventory must still match disk and the evaluation day. Missing, renamed or replaced services, incomplete coverage and stale observations cannot establish an upgrade. Verified refers to an inventory transition only.

`follow_up(evidence=..., scope=..., prior_report=..., latest=..., scan=..., inverse=...)` combines the named assessment inputs with optional current inventory arguments and optional complete inputs for `protection_cleanup_review.owner_packet`. A candidate alone cannot trigger cleanup. Review overdue protection first. With current protection and every copy upgraded, independently check the exact inverse, both suites and the regression. A successful linked review still needs separate human removal approval.

`portfolio` accepts a list of 1–32 (work item number, follow_up arguments) pairs. The caller must independently authorize and bind each immutable input set to its work item before grouping. Use different positive numbers for different projects or reviews. Identical retries collapse within an item. Conflicts preserve every distinct assessment including unknown or overdue results. Resolve conflicts manually. No polling, scheduling or persistence occurs.

## Read-only command

Run from the tool checkout with explicit local paths and host-supplied values. Use UTC seconds for the trusted evaluation clock.

```sh
python -B -m scripts.protection_followup_cli --packet archive/forward.json --packet-sha256 "$PACKET" --scope archive/scope.json --prior-report archive/report --at "$UTC" --json
```

Omit `--json` for English text. Add `--approval archive/decision.json --approval-sha256 "$DECISION"` for a decision. Add `--receipt archive/applied.json --receipt-sha256 "$RECEIPT" --after-suite archive/after.json --observed-sha256 "$TREE"` for application. For an advisory comparison add `--latest current/osv.json --latest-sha256 "$OSV"`. For copies also add `--root app --source web/audio.py --current-report current/report --current-sha256 "$SUMMARY" --scanned-on "$DAY"`. The CLI stops before inverse checks. Exit 0 means the view was produced. Invalid or stale evidence exits 2 without a view.

## Offline rehearsal

Run `python -B -m pytest -p no:cacheprovider -q tests/test_protection_followup_cli.py -k rehearse` in the provisioned environment. The test creates disposable web and worker projects. It simulates an owner decision, runner outcomes and application receipt. It never deploys a guard or executes the projects.

1. With the archived packet only, expect pending approval. Check owner authority and review the exact diff before recording a decision.
2. With the simulated receipt, expect verified application on the selected copy and no documented fix. A separate future-clock branch requires protection review after expiry. It grants no extension.
3. At the original evaluation time, the new snapshot suggests 1.1.0. Upgrade and rescan both services. The mixed inventory still requires an upgrade.
4. After both upgrades, verify the inverse and regression independently. The linked review ends at pending removal approval. A human must approve any removal and verify its actual outcome separately.

The test compares project bytes at the end and rejects a stale scan without printing a view.
