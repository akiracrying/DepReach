# Run DepReach on Linux

[GitHub Actions](CI.md#github-actions) · [Tested builds](PREVIEW.md) · [Roadmap](ROADMAP.md) · [Backlog](BACKLOG.md) · [Delivery](DELIVERY.md)

Start with an Ubuntu runner and a read-only check. DepReach shows which
versions an advisory affects, how many copies exist and which parent
dependencies brought them in. A single advisory can affect two installations
that need different repairs. For supported projects, a separate trusted
job can test an update and prepare a draft pull request.

## Install the tested preview

Use a successful GitHub Actions run for a DepReach commit you trust.
Follow [Choose a build](PREVIEW.md#choose-a-build) to download and extract
the wheel and npm preview. From a separate trusted checkout of DepReach
at that revision, use Bash with Python 3.11. Set `KIT` to the absolute path
of the extracted directory, `COMMIT` to the full commit SHA and `CHECKSUM`
to the digest of `SHA256SUMS` from the distribution job summary. Keep this
directory private until installation finishes. Stop if any command fails.

```bash
python3.11 -I -S scripts/check_preview.py "$KIT" --commit "$COMMIT" --sha256 "$CHECKSUM"
python3.11 -m venv "$HOME/.venvs/depreach-preview"
export PATH="$HOME/.venvs/depreach-preview/bin:$PATH"
python -I -m pip install --only-binary=:all: "$KIT"/depreach-*.whl
python -I -m pip check
depreach --help
```

Use a fresh virtual environment outside the application. This installation
needs a trusted package index for dependencies. For disconnected runners
see the [Linux x86-64 and ARM64 previews](PREVIEW.md#linux-offline-installation)
and [offline ZIP](OFFLINE.md#transfer-one-zip).
For a Node launcher see the [private npm archive](NPM_CLI.md). These
development features may differ from the published PyPI release.

## Try an offline example

```bash
depreach demo --extended --ai-preview -o .depreach-ci/demo
```

Open `.depreach-ci/demo/index.html`. The demo uses fictional dependencies
and local snapshots. It never runs application code or contacts a model.
Use a fresh output directory for each run. Discovery skips `.depreach-ci`.

| File under the demo directory | What to check |
|---|---|
| `original/index.html` | Two parent packages install separate copies of the same affected npm version. |
| `dependency-review.html` and `dependency-review.json` | Preview the counts and limitations that would reach an AI provider. Source, file paths and package names stay local in this mode. |
| `before/index.html` and `after/index.html` | The example updates both npm copies and a Python dependency. One of three findings remains. The demo does not run application tests. |
| `control/index.html` | A temporary feature flag change is proposed. The configuration is unchanged and the risk remains open. |
| `watch/index.html` and `fleet/index.html` | A recheck finds a new advisory. The combined view shows four services and their coverage gaps. |

## Choose a GitHub workflow

Change into a trusted checkout of your **application** and keep the
separate DepReach environment on your PATH. Check the detected inputs first.

```bash
depreach doctor . --json
```

`doctor` works offline. On a new machine a missing VDB can yield exit code 3.
Check the advisory source in the result. If you have a trusted OSV snapshot,
run `depreach doctor . --json --advisories /data/osv.json`. You can generate
a workflow without a local database.

**One release check.** Use `depreach init . --sca` for the full-inventory
Critical gate and daily maintenance. [Zero-Config Autopilot](AUTOPILOT.md)
shows how to connect publishing, read the agent queue and enable optional
AI and reviewed calls. Choose one profile before writing any files.

**Read-only pilot.** Preview the check for new High or Critical findings on
pull requests. Manual dispatch checks the full inventory. There is no
schedule or write permission in this workflow.

```bash
depreach init . --new-only --fail-on high
```

**Autopilot.** For monitoring and eligible update drafts, preview this
configuration instead. The generator also lists the selected test profiles.

```bash
depreach init . --autopilot
```

The tested preview embeds the Action revision. For an installation from
source, add `--action-sha "$DEPREACH_ACTION_SHA"` with the full reviewed
DepReach commit available on GitHub.

Review the YAML for your chosen setup. Repeat that command with `--write`
to create the files in `.github/workflows` and review them in a pull request.
Both options use `depreach.yml`. An existing workflow with a reserved name
can block generation. Keep existing files for comparison and reconcile
changes before enabling them. Generation itself never pushes changes,
starts a schedule, opens a pull request or changes repository settings.

### What runs after you enable autopilot

Generated GitHub jobs use `ubuntu-latest`. Each scheduled workflow also
supports manual dispatch on the default branch.

| Workflow | Trigger | Behavior |
|---|---|---|
| `depreach.yml` | PR or manual | Read-only. PRs compare with the base commit. New High and Critical findings and additional affected copies at those levels fail the check. Manual dispatch scans all supported inputs. Repository rules determine whether a failing check blocks merging. |
| `depreach-watch.yml` | Daily at 05:37 UTC | Read-only. The first run on a new commit takes a fresh inventory and applies the severity threshold. Later runs on that commit flag new advisories, changed severity and revised fix hints at any level. |
| `depreach-updates.yml` | Daily at 05:17 UTC if a checker is available | Eligible jobs can fetch packages, test an update and open a draft. Only those jobs receive `contents: write` and `pull-requests: write`. The team decides whether to merge. |
| `depreach-services.yml` | Daily at 05:17 UTC for two to eight supported read-only services with no draft jobs | Aggregates read-only reports. A missing expected service is visible and affects the job outcome. |

The two workflows at 05:17 UTC are alternatives. Mixed repositories can
also get an overview of up to eight independent services in the updates
workflow. See [service selection](CI.md#independent-services-in-one-repository).
For GitLab use the [scan generator](CI.md#gitlab-and-other-runners).

### Data and permissions

* The default VDB source can download database updates. Explicit `--source osv`
  sends package names, ecosystems and versions to the OSV API, including on
  PRs. In this mode watch also checks for newly matched Go package imports.
  For disconnected scans use `depreach ci . --offline` with a populated VDB
  or a trusted [advisory snapshot](CI.md#data-providers).
* Update jobs can contact registries. Allow writes only in a trusted
  default-branch job. GitHub Actions needs permission to create pull
  requests. Both versions must pass comparable tests in supported isolation.
  Review the diff and the evidence before merging.
* AI is off by default. To inspect proposed requests locally, run
  `depreach init . --autopilot --ai-preview --ai-scope dependencies`
  and review the generated workflow. After it runs, open `ai-review.html`
  and `ai-review.json` in the scan artifact. Read-only scans preview
  dependency checks. Draft jobs preview update checks. No request goes to
  a model in preview mode. [Live review](AI_REVIEW.md#explanations-in-github-actions)
  requires separate configuration. A model cannot authorize a change or
  decide the gate.

## Add a call path review

For one Python or npm root, preview a separate read-only Ubuntu job.

```bash
depreach init . --reachability --ai-preview --ai-scope reachability
```

The scanner picks one entry point and reads an approved artifact containing
reviewed targets and package archives. Optional test coverage must match
the selected installation. [Seal the artifact and approve its digest and IDs](CI.md#seal-a-review-artifact)
before running the job. The preview needs no model key. Use
`--autopilot --reachability` to include this job with the other workflows.

## Check the limits of each result

A dependency path identifies how a library entered the project. A static
call path and a test observation answer separate questions. See
[reviewed evidence](CI.md#attach-reviewed-evidence) for trusted inputs,
supported Python and npm projects and optional coverage. Treat `unknown`
and `unsupported` as inconclusive. A path alone cannot establish
exploitability.

| Project | Update scope |
|---|---|
| Python | Exact `requirements.txt` pins and supported unittest or pytest layouts. Pin pytest itself when using it. DepReach checks wheel identities, dependency constraints and comparable passing suites before and after the edit. |
| npm or pnpm | Supported `package-lock.json` v3 trees or single-project `pnpm-lock.yaml` v9 with `node:test`. Each affected copy must pass version checks. |
| Go | For one supported module with tests and only public dependencies, opt into drafts with [`--allow-go`](CI.md#go-update-drafts). The public proxy and checksum service receive module names and versions. |
| Rust, Maven, NuGet and uv | Use dedicated [update procedures](AUTOFIX.md). Required metadata, local inputs and test images vary. Autopilot does not grant these projects write jobs. |
| Bun, Composer, Bundler and other inputs | Inspect [inventory and supported paths](CI.md#inputs-and-evidence). Ambiguous layouts keep a read-only scan. |

## Follow up when there is no verified fix

1. Open `index.html` and find `projects[].artifacts` in `summary.json`.
   In the matching directory, inspect `open-risks.json` for each installation,
   dependency path, coverage gap and reason an update stopped.
2. Record a [temporary mitigation](AUTOFIX.md#when-there-is-no-verified-update)
   with a review date. A code or configuration change requires an approved
   rule and tests. A new release alone leaves the finding open.
3. Optionally [monitor deadlines and registry metadata](CI.md#follow-up-when-there-is-no-verified-update).
   The separate `init --watch` generator and autopilot share `depreach-watch.yml`.
   Compare the workflows before enabling your selected events. A recheck
   with no new events can exit 0 while a risk remains open.
4. After merging a repair, rescan the changed project and verify every
   affected copy. A missing dependency edge can hide an earlier finding.
   Investigate lost coverage before closing a risk.
