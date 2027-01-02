# Offline protection decision

Use `scripts.protection_decision.inspect` on a single immutable [checked proposal](PROTECTION_PROPOSAL.md). Supply selected (the checked arguments), the independently pinned request_sha256 and the trusted owner packet as a bytes and SHA-256 pair. The reader rechecks the report, installation, wrapper and runner evidence. A successful match grants no write permission.

`summary` uses the independently current request pin and a UTC review time. It explains pending evidence, expiry, replacement or readiness for review. Only a ready selection can disclose the local diff with `include_diff=True`.

`compare` evaluates a separate recorded choice against the deterministic limit on the same input. A duplicate produces identical fingerprints. Abstention and rejection leave the rule unchanged.

`decision` accepts a host-authenticated decline bound to request_sha256 and packet_sha256. Reasons are scope_mismatch, behavior_change or insufficient_tests. Missing feedback is pending. No response here can authorize a change.

`revisit` accepts a separately pinned prior decision. Stale source or report evidence requires new checks. A refreshed selection with new pins starts independent review. An unchanged declined proposal stays declined.

`cleanup` takes the archived forward packet, follow-up inputs and an independently attested inverse rescan. A remaining unresolved service retains the guard. Even a clean rescan can only request removal approval. Deployment is unverified.

## Rehearse locally

```sh
python -B -m pytest -p no:cacheprovider -q -s tests/test_protection_decision.py -k "test_walkthrough or test_cleanup"
```

This single command builds two independent authored cases. The first preserves the original report through a decline and fresh review on a separate copy. The second uses a separately approved historical installation for the mixed and clean upgrade paths. No declined change is treated as installed.

A failed after-regression withholds the forward diff. Recheck both normal suites and the before-fail / after-pass boundary results for the selected installation. A mismatched service packet or failed inverse rescan withholds the cleanup diff. Retain the guard until the per-installation upgrade, inverse suites, regression and clean rescan are verified again. Neither case permits shipping.

## Reviewer checklist

The operator sees one project number, package URL, component reference, advisory, review deadline and the two evidence fingerprints. Compare the installation and the current host selection before opening the sensitive diff. The project number must be an integer. Reconfirm current inputs if a report or wrapper changes. A pending review has no deadline extension.

The recorded model reply only selects a local rule. The fixture simulates operator identity, pins, decisions, application evidence and isolated runner receipts. The authored doubles exercise both input lengths and the cleanup fixture scans disposable copies offline. A trusted host must independently verify those receipts, the present installation, owner authority and deployment state. Keep removal approval separate from execution and verify deployment afterward.

Run the focused checks from the development environment.

```sh
python -B -m pytest -p no:cacheprovider -q -rs tests/test_protection_decision.py tests/test_protection_proposal.py tests/test_protection_followup.py
```
