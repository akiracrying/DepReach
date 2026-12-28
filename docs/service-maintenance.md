# Evaluating temporary controls in service maintenance

**Status.** The CLI can preview and test an approved flag edit today.
Generated repair jobs handle dependency updates only.
The [proposed job](#proposed-maintenance-job) below would evaluate a
temporary control for one service without editing the checkout. It is
a design for a future integration. The finding stays open and the
release decision stands.

## Available today

[Service maintenance](CI.md#repair-independent-services-with-one-sca-check)
can verify dependency updates and create drafts. The generated workflows
do not evaluate control rules. The [Action](../action.yml) accepts a
`mitigations` policy for a trusted read-only scan. It has no input for
a flag edit rule.

The [standalone CLI](AUTOFIX.md#disable-one-reviewed-feature-flag) accepts
`--mitigations` and `--mitigation-rule` together. The external policy names
an owner, advisory, exact package version, upstream status and review date.
The rule binds the manifest, package URL, advisory, policy SHA-256, flag
key path and exact before and after file hashes. It permits only a single
`true` to `false` edit in `feature-flags.json` or
`config/feature-flags.json` relative to the scan root.

A preview can return `proposed` without testing or changing a file. With
a [custom checker](AUTOFIX.md#test-the-project-before-writing) supplied
through `--verify-image`, an eligible proposal can reach `verified` after
both snapshots pass. The CLI runs the checker only when the scan exits 0.
A custom checker's exit codes alone cannot establish that the same tests
ran. Local application requires explicit `--apply`. Even an applied edit
has `effect: unverified`. A flag already at the approved final bytes gets
`already_disabled` without new test evidence.

## Reproduce the offline preview

Run this Python block from a trusted DepReach checkout with its Python
environment active and assertions enabled. It calls the existing
[extended demo](../scripts/demo_extended.py) in a temporary directory.
The demo updates its own synthetic examples. Both follow-up scans use
the same untouched `control-app` and local JSON inputs. No Docker image,
package installation, application execution or provider connection is needed.

```python
import json
from pathlib import Path
import subprocess
import sys
import tempfile

cli = [sys.executable, "-B", "-m", "depreach"]
with tempfile.TemporaryDirectory() as work:
    demo = Path(work) / "demo"
    subprocess.run([*cli, "demo", "--extended", "-o", demo], check=True)
    app, data = demo / "control-app", demo / "extended-data"
    flags = app / "feature-flags.json"
    before = flags.read_bytes()
    assert json.loads(before)["options"]["renderPreviews"] is True
    for threshold, expected in (("never", 0), ("high", 1)):
        out = Path(work) / threshold
        result = subprocess.run([
            *cli, "ci", app, "--offline", "--fail-on", threshold, "-o", out,
            "--advisories", data / "control-osv.json",
            "--mitigations", data / "control-policy.json",
            "--mitigation-rule", data / "control-rule.json",
        ])
        summary = json.loads((out / "summary.json").read_bytes())
        control = json.loads((out / "mitigation-control.json").read_bytes())
        risk, = json.loads((out / "project-0001/open-risks.json").read_bytes())
        assert result.returncode == summary["exit_code"] == expected
        assert summary["policy"]["triggered"] == (expected == 1)
        assert summary["findings"] == 1 and not summary["applied"]
        assert control == summary["mitigation_control"]
        assert control["status"] == "proposed" and control["project_tests"] == "not_run"
        assert control["effect"] == "unverified" and risk["status"] == "open"
        assert risk["advisory"] == "EXAMPLE-CONTROL" and flags.read_bytes() == before
        print(threshold, result.returncode, control["status"], risk["status"])
```

Look for `never 0 proposed open` and `high 1 proposed open`. The fictional
High advisory still fails the second policy. Neither run measures whether
turning off previews prevents harm. The temporary directory is removed
when the block exits.

## Proposed maintenance job

Start with a report-only pilot. Keep the existing public check and draft
jobs unchanged. Run the evaluation as a separate consumer of the trusted
scan. The conditions below are acceptance criteria for future integration.

1. **Authorize the run.** Require explicit opt-in, a scheduled or manual
   run on the exact default branch of a non-fork GitHub.com repository,
   and `needs.depreach-sca.outputs.checked == 'true'`. Reject cancellation,
   PRs, merge queues, tags, missing scan uploads and incomplete exits.
   Give the job only `contents: read` and `actions: read`. Disable persisted
   checkout credentials. Give the evaluator no write token, model key,
   deployment credentials or permission to create a PR.
2. **Bind the service.** Obtain the expected repository, commit, literal
   service path, policy, rule and advisory snapshot digests from a protected
   approval record outside the checkout. Verify them before evaluation and
   again before accepting results. Match the exact scan revision and
   service manifest. Reject links, overlapping directories, stale approvals,
   missing edges that prevent identification and ambiguous matches.
   Record every affected installation and parent path. A flag test in one
   service cannot clear another copy or service.
3. **Establish eligibility.** Require one active `no_fix_available`
   attestation for the selected risk through its inclusive UTC review date.
   Missing release data or a failed upgrade alone is insufficient. Stop on
   any fix hint for that package version in the service, conflicting evidence,
   lookup errors or skipped inputs. The CLI allows an exact Python pin with
   only `transitive_closure_not_established`. Preserve that gap and make
   no claim about unseen copies.
4. **Preview in isolation.** Use a clean immutable copy of the selected
   service as the CLI root, with service-relative rule paths and separate
   read-only external inputs. Use the same offline arguments and policy
   threshold as the approved scan. Write into a fresh output directory.
   Never combine this step with `--project-directory`, `--github-draft`,
   `--apply` or dependency updates. On policy exit 1 retain the decision
   and preview only. Never lower the threshold to start tests.
5. **Compare checks.** For an eligible exit 0 proposal only, repeat with
   a preloaded, digest-pinned custom checker on a disposable Linux worker.
   Isolate both runs without network, credentials, writable checkout or
   access to the Docker socket. Exercise both the selected feature's
   expected state and unrelated functionality. Require two passing results,
   the same nonzero test count and the same digest of test identifiers.
   Reject skips, timeouts, changed inputs or missing proof. This comparison
   needs new trusted checker evidence bound to each snapshot. Until that
   evidence exists, report comparability as unknown even when the CLI
   records `verified`.
6. **Preserve evidence.** Keep the original scan immutable. Upload a
   separate private report per service and check its upload ID. Include
   the revision, service, installation identities, advisory, owner, expiry,
   approval digests, decision and reason. Retain `summary.json`,
   `mitigation-control.json`, `findings.json`, the project's
   `open-risks.json` and `verification.json` when checks ran. Exclude source,
   flag values, raw rules, credentials and test logs. Fail the evaluation
   on a missing required report. Leave SARIF, reachability, policy and
   `effect: unverified` intact.

## Acceptance checks

| Scenario | Required outcome |
| --- | --- |
| Approved rule and equal passing suites | Record compatibility for this service and revision only. Keep the risk open. |
| Same package in two services | Evaluate only the approved service. Preserve findings for both. |
| Expired approval, replacement rule or new fixed version | Reject the previous authorization. Revisit the upgrade or request renewed review. |
| Failed baseline, changed suite, missing proof or failed upload | Withhold a successful evaluation. Never apply an edit. |
| Policy failure or already disabled flag | Preserve the policy outcome. Record that no new tests ran. |
| Untrusted event or missing handoff | Skip evaluation before reading private inputs. |

Use the [control tests](../tests/test_ci_flag.py) and
[policy tests](../tests/test_mitigations.py) for current behavior. Add
workflow tests for the proposed event, permission, scope and artifact
checks before enabling the pilot. On each trusted recheck, reassess expiry
and newly available fixes. The service owner still needs independent
evidence of deployed behavior and a plan to retire the temporary control.
