# Zero-Config Autopilot

Add one `depreach-sca` check to a GitHub Actions pipeline. The default
scan checks the entire supported inventory, including old findings and
additional copies. A **Critical** match fails the check even if a call
path is unknown or a draft exists. No AI key, package manifest list or
test command is needed to start.

## First run

In a separate Python environment, install the current release. Run setup
in a trusted checkout of your application.

```bash
python -m pip install --upgrade depreach
depreach init . --sca --write
```

For a source installation, append `--action-sha "$DEPREACH_ACTION_SHA"`
to the setup command. Use the reviewed 40-character DepReach commit
containing this feature. The published wheel supplies its own pin.
Omit `--write` to preview the files. If upgrading an existing deployment,
update its pinned action references using the preview. The CLI leaves
existing files untouched.
Generation runs offline and never pushes, changes settings or overwrites
existing workflows. Review and commit the files in your application.
Reconcile any older DepReach workflows first to avoid duplicate schedules.

| Generated file under `.github/workflows/` | When it runs | What it can do |
| --- | --- | --- |
| `depreach-sca.yml` | Pull requests, merge queue, `v*` tags and reusable workflow calls | One read-only Ubuntu job. Scan, apply policy, summarize actions and upload artifacts. |
| `depreach-maintenance.yml` | Daily at 05:17 UTC or manual dispatch on the default branch of a non-fork GitHub.com repository | Call the same check. Optionally review approved evidence and consult a model. Eligible projects get separate jobs to verify repairs and open drafts. |

Use the first file alone for a read-only pilot. Use both for maintenance.
Set the repository variable `DEPREACH_REPAIRS` to `off` to keep the schedule
without registry lookups by repair jobs or draft creation. The scanner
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

## Automatic application calls

Starting with 0.3.1, the generated check inspects the checkout on the
first scan. The job installs its own parsers. There is no entry point,
model key, artifact ID, registry lookup for source or approval step for
this analysis. No project import, build, install script or test runs here.

Open `sca-brief.html` or inspect `entries[].application` in `sca-brief.json`.
Paths are relative to the manifest directory. The JSON includes source
digests, lines, symbols and the workflow revision. The revision identifies
the GitHub event. File digests identify the bytes observed in the checkout.
Keep these artifacts private. The public job summary only includes counts
and fixed guidance about calls.

| Result | Interpretation |
| --- | --- |
| `package_call` | An explicit import and call match the candidate package. Python import names can differ from distribution names. |
| `parent_call` | An application call matches a root package on a recorded path to this copy. The deeper call is unresolved. |
| `unknown` | Evidence is absent or inconclusive. Inspect the project's gap codes. |
| `unsupported` | The manifest has no application call adapter. Inventory policy still applies. |

For example, calling `client.fetch()` can help locate the owner of an
affected transitive parser. That call alone cannot show whether the client
uses the parser. An unused function, test or example can contain a match.
Loaders, import hooks, aliases and runtime mutations can change resolution.
The existing target review and release policy stay independent.

Python uses same-name imports with `requirements.txt` or `requirements-*.txt`.
Competing Python inputs in one directory prevent matching. npm uses
`package-lock.json` or `npm-shrinkwrap.json` with `package.json` and
JavaScript or TypeScript sources. A [root pnpm v9 importer](GITLAB.md#inspect-application-calls-in-the-job)
also supports call hints when its selected snapshots and edges match the
inventory. Workspaces are excluded. The scan
rechecks the dependency inputs and captured sources. Changed inputs,
unsafe links or size limits leave uncertainty visible.

The brief considers up to 12 affected projects, 2,000 installation matches,
and five sites per entry. Each project has a 6,000-entry walk budget,
128 source files, 256 KiB per file, 2 MiB total and 256 call sites.
Nested projects and standard build or vendor directories are skipped.
Missing sites never imply that an affected function is unreachable.

## Optional automation

**Verified drafts.** GitHub must allow Actions to create pull requests.
Only repair jobs get write permissions through the built-in bot token.
For a supported root Python, npm or pnpm project, one repair job selects
the [test profile](START.md#choose-a-github-workflow) at run time.

For [independent services](CI.md#repair-independent-services-with-one-sca-check),
`depreach init . --sca` selects eligible directories during setup. For
example, a Python API and an npm client get one shared read-only check
and two separate repair jobs in `depreach-maintenance.yml`. Each job
rechecks its service, downloads eligible packages, runs isolated tests
before and after the change and uploads its own report. Review the
preview again when services, lockfiles or test profiles change.

A policy failure can still permit repairs. An incomplete exit or a
missing required scan upload blocks the handoff. Ambiguous service
layouts and discovery limits leave maintenance read-only. A draft cannot
clear the release gate, merge itself or publish a package. Test interactions
between services separately before merging.

**Public Go modules.** Go inventory stays read-only by default. For a
standalone root module whose dependencies are all public, preview
`depreach init . --sca --allow-go`. This authorizes the trusted repair
job to send module names and versions to `proxy.golang.org` and
`sum.golang.org`. Setup cannot verify module visibility. The public check
never receives this permission. The option selects Go exclusively.
Mixed or unsupported layouts stay read-only. See the
[Go draft requirements](CI.md#go-update-drafts) before enabling it.

**AI review.** By default `ai-review.html` and `ai-review.json` preview
the request offline on eligible reports. For live advice, set the secret
`DEPREACH_AI_KEY` and variable `DEPREACH_AI_MODEL`. Optionally set
`DEPREACH_AI_PROVIDER` to `openai` (default), `deepseek` or `claude`.
Only trusted maintenance runs receive the configured key. Review the
[disclosure and limits](AI_REVIEW.md#explanations-in-github-actions)
before enabling it. One scan per maintenance run can request advice on
up to three items. For dependency reviews, the job first orders findings
using the local brief. Only numeric finding positions pass to the AI step.
It rebuilds anonymous evidence from the original scan. No application
source, file names or symbols are added to provider requests.
Repair jobs always preview locally. No model can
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

**Local build selection.** If your runner already has a read-only store
of sealed Python or npm builds, a dedicated [offline CI command](CI.md#select-a-sealed-build-from-a-local-store)
can select one by exact repository and commit. Supply `--evidence-store`
and an independently approved `--evidence-index-sha256` together with
`--evidence-repository` and `--evidence-revision` from trusted CI metadata.
A missing or ambiguous match stops the job without a fallback. The generated
GitHub workflow still uses the three artifact settings above. The first
scan and release policy require no store.
