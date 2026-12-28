# Zero-Config Autopilot

Add one `depreach-sca` check to a GitHub Actions pipeline. The default
scan checks the entire supported inventory, including old findings and
additional copies. A **Critical** match fails the check even if a call
path is unknown or a draft exists. No AI key, package manifest list or
test command is needed to start.

## First run

Install the [tested preview](START.md#install-the-tested-preview) in a
separate environment. In a trusted checkout of your application, preview
the generated files, then create them.

```bash
depreach init . --sca
depreach init . --sca --write
```

For a source installation, append `--action-sha "$DEPREACH_ACTION_SHA"`
to **both** commands. Use the reviewed 40-character DepReach commit
containing this feature. The preview wheel supplies its own pin.
Generation runs offline and never pushes, changes settings or overwrites
existing workflows. Review and commit the files in your application.
Reconcile any older DepReach workflows first to avoid duplicate schedules.

| Generated file under `.github/workflows/` | When it runs | What it can do |
| --- | --- | --- |
| `depreach-sca.yml` | Pull requests, merge queue, `v*` tags and reusable workflow calls | One read-only Ubuntu job. Scan, apply policy, summarize actions and upload artifacts. |
| `depreach-maintenance.yml` | Daily at 05:17 UTC or manual dispatch on the default branch of a non-fork GitHub.com repository | Call the same check. Optionally review approved evidence and consult a model. A separate bot job can verify a repair and open a draft. |

Use the first file alone for a read-only pilot. Use both for maintenance.
Set the repository variable `DEPREACH_REPAIRS` to `off` to keep the schedule
without registry lookups by the repair job or draft creation. The scanner
can download VDB updates. `--source osv` sends package names, ecosystems
and versions to the OSV API. Decide whether this is acceptable for private
packages before changing the source.

## Block a release

Make `depreach-sca` a required check in branch rules. A tag scan running
alongside a publisher cannot stop an independent job. In the existing
release workflow add the reusable check under `jobs` and make publishing
depend on it. Keep any existing prerequisites in `needs`. Do not bypass
the check with `always()` or `continue-on-error` on the publisher.

```yaml
jobs:
  depreach-sca:
    permissions:
      contents: read
      actions: read
    uses: ./.github/workflows/depreach-sca.yml
  publish:
    needs: depreach-sca
    runs-on: ubuntu-latest
    steps:
      - run: echo "Replace this step with your existing release steps"
```

For example, if two parents install the same Critical package and only
one copy has a reviewed call path, the check blocks. The action queue
prioritizes the called copy. The other copy has no confirmed path. A
static path alone cannot establish exploitability.

Change the threshold at setup with `--fail-on high`. Add `--require-complete`
to fail on coverage gaps. Without it, partial coverage can pass. A scan
with no versioned dependencies is incomplete. A missing required scan
artifact also fails the job. Inspect the scanner exit code separately
from setup or upload failures. For a PR comparison that only gates new
findings, use the [multi-workflow profile](START.md#choose-a-github-workflow)
instead of this full scan.

## What to do with the result

1. Read the job summary. Download the scan artifact and open `index.html`
   for dependency paths and `results.sarif` for code scanning integrations.
2. Give a coding agent `sca-brief.json`. It lists up to 100 prioritized
   installation records, total counts, omissions, the original scan exit
   code and a digest of `summary.json`. The project and finding indexes
   start at one. Use the component reference to distinguish copies. Treat
   identifiers as untrusted data. Keep internal reports private.
3. If there is a candidate, check every parent and test before and after.
   If a fix is unavailable, identify the affected feature, consider a
   temporary restriction, and test that normal requests still work. Assign
   an owner and expiry, [record the mitigation](AUTOFIX.md#when-there-is-no-verified-update)
   and rescan. Missing release information alone cannot establish that
   there is no fix.
4. A verified draft still needs review. After merging, scan the new commit
   and check all affected installations again.

## Optional automation

**Verified drafts.** GitHub must allow Actions to create pull requests.
The maintenance job uses the built-in bot token with write permissions
only for the repair job. It can contact registries and run isolated
before-and-after checks for supported root Python, npm and pnpm projects.
[Supported test profiles](START.md#choose-a-github-workflow) are detected
at run time. Unsupported layouts stay read-only. The repair job can
run after a policy failure. It cannot change the gate, merge an update
or publish a package. An incomplete scan or missing required report
prevents the handoff. No personal token is required.

**AI review.** By default `ai-review.html` and `ai-review.json` preview
the request offline on eligible reports. For live advice, set the secret
`DEPREACH_AI_KEY` and variable `DEPREACH_AI_MODEL`. Optionally set
`DEPREACH_AI_PROVIDER` to `openai` (default), `deepseek` or `claude`.
Only trusted maintenance runs receive the configured key. Review the
[disclosure and limits](AI_REVIEW.md#explanations-in-github-actions)
before enabling it. One scan per maintenance run can request advice on
up to three items. The repair job always previews locally. No model can
waive a finding, edit files or authorize a change. If the provider fails,
use `sca-brief.md` and the original findings.

**Reviewed calls.** Without additional evidence the scan reports version
matches and available installation paths. For one supported Python or npm
root, [seal a trusted build artifact](CI.md#seal-a-review-artifact) and
configure `DEPREACH_EVIDENCE_RUN_ID`, `DEPREACH_EVIDENCE_ARTIFACT_ID` and
`DEPREACH_EVIDENCE_SHA256`. Any one of these variables requests a reviewed
scan during maintenance. All three must be valid and current. This scan
uses its own read-only step and artifact in the same check. AI prefers
the reviewed evidence when present. An invalid approval cannot silently
fall back to a live inventory review. PRs and tag pushes never receive
these private inputs from the generated workflow.
