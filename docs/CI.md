# DepReach in CI

One command scans a checkout, groups each installation by project, checks the
versions against an advisory provider and saves a plan for every supported
update. This page describes the development checkout. Install the trusted
scanner separately from the project you are scanning.

```bash
depreach ci /path/to/checkout
```

The default run writes to a new `.depreach-ci/<run-id>` in the working
directory. Supply `--output` for a specific **new** directory. The scanner
does not install the application's packages, import the project or run its
hooks. Missing data stays visible even when zero findings are returned.
The default provider refreshes the local VDB when needed. For a disconnected
run, use `--offline` with a populated local VDB or `--advisories`.

For projects managed by uv, an explicit [offline resolver](AUTOFIX.md#offline-uv-lock-updates)
can prepare an update to a direct or transitive dependency. Normal scans
read `uv.lock` without running uv.

## Protect approved build inputs

Use an immutable checkout, read-only build exports and a separate output
directory. Prepare approvals outside the scanned project. An approval
must come from a trusted source that knows the expected project and
build. A digest copied from an untrusted artifact cannot establish
its origin.

The shared build reader records SHA-256 and filesystem identity when it
captures a file. It checks the bytes again before writing findings for
approved selections and compiled or static call reviews that use the
reader. This covers inventory exports, review catalogs and captured
sources or binaries, including same-size edits with restored modification
times. The GitHub Actions scan verifies its selected files as a group.

If a final check fails, the command exits 4 and withholds the affected
findings from project JSON, combined JSON and SARIF. Diagnostic files
such as an inventory or draft plan can still exist. Treat a failed run
as incomplete. Fix the input mismatch and scan into a new directory.
The check cannot prevent concurrent writes or changes after verification.
It does not authenticate saved reports. Keep snapshots and results
protected throughout the job. See the [verification benchmark](ADAPTER_CHECKS.md#measure-build-input-verification)
for a reproducible timing comparison.

## Preview a read-only GitHub workflow

From a reviewed [development build](PREVIEW.md) with its Action revision
embedded, run the following in a trusted checkout.

```bash
depreach init . --fail-on never --ai-preview --ai-scope dependencies
```

This prints YAML without writing it, running the application or contacting a
model. From source, add `--action-sha` with the full reviewed commit available
on GitHub. Review the YAML, then repeat with `--write` to create the file.
After a workflow run, open `index.html` and `ai-review.html` in its report
artifact. `--fail-on never` makes findings informational. Input errors and
missing lookup data can still fail a job. For verified update drafts and
daily monitoring, see [autopilot](#start-with-one-command).

## Choose a checker at run time

For a single Python, npm or pnpm project at the repository root, an
existing trusted GitHub job can opt into `autofix`. Replace
`REVIEWED_COMMIT_SHA` with the full 40-digit SHA of a reviewed DepReach
commit that supports this input. The workflow below only runs when
dispatched on the default branch. Keep PR checks in a separate read-only
job or use [the generator](#generate-a-pipeline) to create both workflows.

```yaml
name: DepReach updates
on:
  workflow_dispatch:
permissions:
  contents: read
concurrency:
  group: depreach-verified-updates
  cancel-in-progress: false
jobs:
  update:
    if: github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch
    runs-on: ubuntu-latest
    permissions:
      contents: write
      pull-requests: write
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
      - uses: akiracrying/DepReach@REVIEWED_COMMIT_SHA
        with:
          autofix: 'true'
          github-token: ${{ github.token }}
```

Enabling this mode permits public registry lookups, downloads and a
draft PR for the supported root profile. Use it only for reviewed projects
whose dependency names can be sent to the public registry. A future change
from Python to npm changes the selected registry. For a fixed registry,
use a generated, profile-specific workflow. Keep credentials out of the
checkout. Configure the repository to allow draft creation.

On GitHub.com, a scheduled or manually dispatched default-branch run
selects one of `unittest`, `pytest`, `npm` or `pnpm`. It pulls a pinned
checker image without the draft token, checks release metadata and
archives, and can search for compatible alternatives. The CLI rechecks
the selection before scanning, verification and draft delivery.
Python uses PyPI. The Node profiles use the npm registry, including a
pinned pnpm CLI for pnpm. With `autofix` enabled a local advisory snapshot
does not disable approved registry access. Keep it outside the checkout.
The application tests run with networking disabled. A draft requires a
passing baseline and updated suite. DepReach never merges the draft.

Check the Action's `autofix-profile` output. `read_only_event` means
the event, host or branch could not authorize updates.
`unsupported_project` means no eligible root profile was found. Both
cases run the inventory scan without project registry access, a checker
or a draft token. A missing token for a selected profile or an image pull
failure stops the job. Do not mix this input with manual checker,
registry, draft, service or runtime parameters. The default severity
threshold `never` lets existing findings reach the update step. A stricter
gate can halt delivery. An explicit [advisory source](#data-providers)
or risk feed can still require network access during a read-only scan.

### Go update drafts

Use the Go profile only when **every module is public**, including indirect
dependencies. For one standalone module at the checkout root, preview
[the single SCA check](AUTOPILOT.md#first-run) and its maintenance workflow
with a reviewed DepReach build.

```bash
depreach init . --sca --allow-go
```

With a source installation add `--action-sha "$DEPREACH_ACTION_SHA"` using
the reviewed 40-character DepReach commit. Review both files before adding
`--write`. Setup reads local files without invoking Go. The selector cannot
establish that module paths are public. The flag authorizes disclosure to
`proxy.golang.org` and `sum.golang.org` on eligible maintenance runs.

The read-only `depreach-sca.yml` stays unchanged. Only the separate
`repair` job in `depreach-maintenance.yml` gets write permissions and
`allow-go: 'true'`. It requires the trusted default-branch check to return
`checked=true`, including successful report uploads. A policy failure
can permit repairs while still blocking the release. A missing required
report or an incomplete exit blocks the handoff. The job checks its own
report upload separately. Set `DEPREACH_REPAIRS` to `off` to skip repairs.

With `--sca --allow-go`, missing checksums, missing eligible tests, nested
modules and mixed repositories yield read-only workflows. There is no
fallback to Python or Node.js repairs. The Action rechecks the Go profile
at run time before enabling module downloads. Review the dependency set
again when it changes.

For the separate scan, monitor and draft workflows, use
`depreach init . --autopilot --allow-go`. To configure the Action by hand,
add `allow-go: 'true'` alongside
`autofix: 'true'` in the trusted update job above. This selects **only Go**.
The Go profile requires a non-fork GitHub.com repository, a scheduled or
manual run on its default branch and permission to create pull requests.

The selector looks for a simple `go.mod`, both checksums per requirement
in `go.sum` and a Go test declaration for Linux amd64. Other project inputs,
workspaces and vendored modules prevent selection. A selection authorizes
the [isolated downloader](AUTOFIX.md#built-in-go-checks) to send module
names and versions to the public proxy and checksum service. The actual
baseline and candidate must pass the same nonempty test suite offline.
Only `go.mod` and, when needed, `go.sum` can appear in the draft.

Omit `--allow-go` to keep Go read-only. For private modules use a local
[proxy snapshot with trusted checksums](AUTOFIX.md#update-one-go-requirement)
and local advisory data. Choosing `--source osv` separately authorizes public
advisory queries, including during read-only scans.

## Check local readiness

```bash
depreach doctor /path/to/checkout
depreach doctor . --json --advisories /data/osv.json --releases /data/pypi.json
depreach doctor . --require-autofix --python-version 3.11 --advisories /data/osv.json
```

`doctor` checks offline scan inputs, inventory coverage and the automatic
test profile. It reads both local VDB tables or a supplied OSV snapshot.
It never refreshes a database, installs packages, tests a Docker daemon,
runs project commands or matches advisories. A ready input may still have
partial coverage and open findings. The checks cannot establish whether a
snapshot covers all versions in a checkout or is current.

| Exit | Interpretation |
|---|---|
| 0 | A local source has usable records and all discovered inputs have versioned packages. Partial inventories are shown. |
| 2 | Invalid arguments |
| 3 | Missing or empty advisory data, discovery gaps, no versioned dependencies or a missing required checker profile |
| 4 | An invalid or unreadable local input or unavailable VDB support |

`--require-autofix` requires a supported checker for every project. For a
pnpm project at the repository root, look for `autofix.profile` set to
`node:test` and `autofix.reason` set to `pnpm_node_test_import`.
For [independent services](#independent-services-in-one-repository),
`autofix.profile` is `components` and `autofix.profiles` counts services per checker
without exposing directory names. In a supported mixed layout,
`autofix.reason` is `mixed_component_profiles` and the separate counts
`autofix.drafts` and `autofix.read_only` show the split. A read-only
service can leave `offline_scan_ready` true while this command returns 3.

These are static hints for `init`. Image availability, archive verification,
tests and draft delivery remain unchecked. For a paired Python project,
`pin_graph.status` shows whether [release metadata](AUTOFIX.md#trace-python-pins)
was supplied and whether the graph was reconstructed. A missing local VDB
can be expected on a new runner. A normal online `ci` run can refresh it.

## Generate a pipeline

These commands print YAML by default. For GitHub, a trusted wheel or
sdist from the official build workflow carries the exact Action commit
in `scripts/action_commit.json`. The npm launcher uses the same wheel.
The generator reads the revision from its own installation. It never
looks up a branch, a tag or the scanned project's Git history. Trust the
package source before using its revision.

Use `--action-sha` with the full SHA of a reviewed DepReach commit to
override this default. It is required for a plain source checkout,
an unstamped distribution or unreadable revision metadata. For GitLab,
use the digest of a CLI image you built and published from the
[container instructions](CONTAINER.md).

```bash
depreach init /path/to/checkout --action-sha "$DEPREACH_ACTION_SHA" --new-only --fail-on high
depreach init /path/to/checkout --platform gitlab --image "$DEPREACH_IMAGE"
```

The default `--source vdb` checks packages locally and can refresh the
database over the network. To use the [OSV API](#data-providers), pass
`--source osv` during generation. GitHub and GitLab jobs will send
package ecosystems, names and versions to OSV, including those from PRs,
base checkouts and individual services. The generator itself makes no
queries. Consider private package names before choosing a source.

For a plain GitHub or GitLab job, set `--python-version 3.12.1` for target
Python markers. The `--sca` profile does not accept this option.
A read-only GitHub workflow can use `--pypi-releases .github/depreach/pypi.json`
to pass local PyPI metadata to the Action. Its inputs are `python-version`
and `pypi-releases`. Use an ordinary file under the workspace with a relative
slash-separated path, up to 1024 characters, and no links or parent segments.
This option makes no requests to PyPI. The advisory source has its own
network settings. A checkout can supply unreviewed metadata on a PR.
Content from a fork cannot establish trusted release evidence.
The Action rejects this option with `allow-pypi` or draft delivery.

### Start with one command

Use the [preview build](PREVIEW.md) or supply a reviewed Action SHA.
Run this in a trusted GitHub project.

```bash
depreach init . --autopilot
```

Read the preview and the selected checker profiles on stderr. Add
`--write` to create new files in `.github/workflows`. Review and commit the
files in your repository to enable the workflows. DepReach never pushes
them, changes repository settings or starts a schedule during generation.

| Generated file | When it runs | What to expect |
|---|---|---|
| `depreach.yml` | Pull requests and manual dispatch | Read-only. PRs check new findings and additional affected instances against the base checkout. Manual runs check the full inventory. The default threshold is high. |
| `depreach-watch.yml` | Daily at 05:37 UTC or manually on the default branch | Read-only. A new commit needs a fresh inventory. The initial scan uses the same severity threshold. Later [rechecks](#generate-a-monitor) flag new advisories, changed severity and changes to suggested fixes at any level. |
| `depreach-updates.yml` | Daily at 05:17 UTC or manually on the default branch | Only generated for supported test profiles. Selected jobs can download packages, run isolated tests and propose drafts. Write access is confined to these jobs. No automatic merge. |
| `depreach-services.yml` | Daily at 05:17 UTC or manually on the default branch | For two to eight [independent read-only services](#independent-services-in-one-repository) with no draft jobs. Creates a report per service and an overview. All jobs use read permissions. |

With `--autopilot --source osv`, every scan and recheck uses OSV and the
monitor also flags `go_import_match` on a saved [Go build](#go-package-imports).

The two daily workflows at 05:17 UTC are mutually exclusive. If neither
applies, the first two workflows still work. Existing files with any of
the four names block `--write` before the first write, including
a previous draft workflow that may still have write access. Files created
concurrently are never overwritten. An interrupted write can leave a
partial set. Review any existing automations separately.

Use `--fail-on never` for an informational severity check, or choose
`any`, `high` or `critical`. This choice does not disable monitor events.
Add `--fail-on-supply-chain` only where the repository has supported lock
inputs. By default lock signals are informational. Add `--ai-preview`
to inspect anonymous requests in scan and update artifacts. The monitor
uses no model. For additional controls use the separate commands below.

### Automatic setup on GitHub

```bash
depreach init . --autofix --daily --new-only --fail-on high
```

Run this in a trusted checkout. It previews the workflow files as
separate YAML documents. Add `--write` to create them. Existing files are
preserved. Both destinations are checked before the first write. A
concurrent change or an interrupted write can leave just the read-only
file. The command never pushes, registers a schedule or requests a token.

1. The generator looks for supported projects with tests. It can
   select Python pins with or without [one wheel hash per package](AUTOFIX.md#update-a-python-pin-and-its-wheel-hash)
   and unittest or [pinned pytest](AUTOFIX.md#built-in-python-checks),
   including the explicit `src` layout. For [node:test](AUTOFIX.md#built-in-nodejs-checks)
   it recognizes npm v3 and [single-importer pnpm v9 locks](AUTOFIX.md#frozen-pnpm-installs-in-the-node-checker)
   with JavaScript or native TypeScript tests. For pnpm, `packageManager`
   must be absent or exactly `pnpm@11.25.0`. The only supported root
   scripts are `test` and `test:unit` running `node --test`. Detection reads
   files. Actual checks run later, inside Docker.
2. The PR workflow has read access. `--new-only --fail-on high` gates new
   high or critical findings. A separate default-branch workflow can open
   draft PRs. Each job scans its project with `fail-on: never` so that
   existing findings can be repaired. The job permits registry downloads,
   tests and a GitHub token with write permissions. Review all package
   names before enabling public registry access. Node jobs explicitly set
   `allow-npm` and `download-npm-archives`. For pnpm this includes a
   separate download of the pinned CLI archive.
3. If detection is inconclusive, the generator prints a reason and emits
   just the read-only scan without write permissions or a draft job.
   `--daily` adds a
   [scheduled trigger](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)
   at 05:17 UTC to the draft workflow when available, otherwise to the
   full scan. Omitting it leaves draft delivery manual.

### Optional explanations

Add `--ai-preview` when generating GitHub workflows. DepReach includes
`ai-review.html` and `ai-review.json` in the artifact after a scan with
exit code 0, 1 or 3. If you also use `--fail-on-supply-chain`, the PR
preview explains lockfile changes. Other runs explain update plans.
This option makes no model requests and adds no provider credentials.

For projects with indirect dependencies, try
`--ai-preview --ai-scope dependencies`. This selects the
[dependency path review](AI_REVIEW.md#review-dependency-paths) in read-only
scan jobs, including PRs with a supply chain gate. It distinguishes several
affected copies from alternative parents of one copy. When a route is
unknown the preview keeps it unknown. The gate remains unchanged.
The [review step](AI_REVIEW.md#explanations-in-github-actions) reports
its own `ai-status`. A provider failure cannot turn a failed policy green.
Set `ai-scope: reachability` alongside `reviewed-evidence` and `ai-mode: preview`
to [inspect the path and test observations](AI_REVIEW.md#review-paths-and-test-observations)
without disclosing file or function names to a model.

### Repair independent services with one SCA check

Run the [Autopilot](AUTOPILOT.md#first-run) preview in a trusted checkout.
For a source installation, set `DEPREACH_ACTION_SHA` to the reviewed
40-character DepReach commit that supports these jobs.

```bash
depreach init . --sca --action-sha "$DEPREACH_ACTION_SHA"
```

For example, consider this checkout with exact Python pins, a matching
npm lockfile and independent tests.

```text
services/api/requirements.txt
services/api/tests/test_contract.py
web/package.json
web/package-lock.json
web/test/contract.test.cjs
```

If the API uses `unittest` and the client imports `node:test`, expect
two workflow files. Add `--write` to create them in a new integration.

* `depreach-sca.yml` keeps one read-only `depreach-sca` job for the
  whole repository. Pull requests, merge queue checks and tag pushes
  cannot start repair jobs.
* `depreach-maintenance.yml` calls that check and adds `Verify services/api`
  and `Verify web`. Each depends directly on the shared check. Only
  scheduled or manually dispatched runs on the default branch of a
  non-fork GitHub.com repository can start them. Set `DEPREACH_REPAIRS`
  to `off` to suppress both.

The caller requires `checked=true`. The scan and any requested approved
review must each return 0 or 1 and upload their reports. A policy failure
stays visible while repairs run. Each repair job has its own concurrency
group, [draft branch](AUTOFIX.md#drafts-for-independent-services) and
report. The Action assigns a fresh artifact name to each invocation.
The job exposes it as `outputs.artifact` and checks the upload ID.
Inspect `project_directory` in the report's `summary.json` to identify
the tested service.

Setup records each literal `project-directory` and its built-in Python
(`unittest` or `pytest`) or Node.js (`node:test` for npm or pnpm) checker.
The CLI rechecks the layout and profile during maintenance. Keep each
service independently testable. A passing run covers that service alone.
Revisit the preview when adding or moving services. Existing workflow
files are never overwritten.

The [service layout rules](#independent-services-in-one-repository) allow
up to eight disjoint directories, including supported scan-only services.
For example, adding a valid Go module keeps it in the shared scan without
giving it a repair job. Nested services, shared workspaces, an unsupported
test profile or incomplete discovery prevent generation of the entire
service repair set. Exceeding 250,000 visited entries or 500 dependency
inputs during setup also produces read-only workflows. Review coverage
before relying on the scan. These limits do not authorize a partial repair
or a fallback to a root draft.

### Independent services in one repository

For example, a Python API, an npm client and a pnpm worker can each
have their own dependency file and tests.

```text
services/api/requirements.txt
services/api/tests/test_contract.py
web/package.json
web/package-lock.json
web/test/contract.test.js
worker/package.json
worker/pnpm-lock.yaml
worker/test/contract.test.ts
```

The separate `init . --autofix --daily --new-only --fail-on high` profile
previews two files. The read-only workflow scans the whole checkout.
The second workflow has three verification jobs and a read-only overview.
The API uses
PyPI. Both Node jobs use the public npm registry. Each job has a
separate [draft branch](AUTOFIX.md#drafts-for-independent-services).
The selected directory is fixed in the reviewed YAML. The scanner checks
the current layout and test profile again before querying registries,
before running tests and before preparing a draft.

With two to eight services the **Service overview** job runs even if
a verification job fails, unless the workflow is cancelled. It uses
[job outputs](https://docs.github.com/en/actions/how-tos/writing-workflows/choosing-what-your-workflow-does/passing-information-between-jobs)
to obtain each scan's `artifact-name`. A download is skipped if that
name is missing. This avoids [downloading every artifact](https://github.com/actions/download-artifact/blob/37930b1c2abaa49bbe596cd826c3c89aef350131/action.yml)
from the run. The job installs the pinned DepReach action without checking
out the application. It needs no registry keys, AI credentials or draft token.

Check the totals in the job summary. Open `index.html` from the
`depreach-fleet-…` artifact for the [service dashboard](#compare-saved-reports-across-services),
or read `fleet.json`. Each label combines the last directory name with
12 hex digits derived from the relative path. The full path appears in
the corresponding collection step. Partial dependency coverage stays visible
without changing a successful scan's outcome. A missing or invalid service
report fails the overview after it publishes results for the other services.
The individual verification jobs retain their own status.

Independent services can join the overview alongside one or more
Python or Node.js services with supported test profiles.
When the checkout contains only two to eight eligible read-only services,
`--autopilot` adds the same overview in `depreach-services.yml`. No job in
that workflow receives a draft token, checker image or package download
permissions. PRs still use one repository scan. The separate `--autofix`
command keeps its original whole-repository scan in this case.
For example, consider this checkout.

```text
services/api/requirements.txt
services/api/tests/test_contract.py
services/search/pom.xml
services/export/go.mod
services/export/go.sum
```

With an exact Python pin and supported unit tests, `init --autofix`
generates one draft job and two read-only jobs. The workflow defaults to
`contents: read`. Only the API draft job has write permissions. The PR
workflow continues to scan the entire repository. The overview covers
the configured service list. Regenerate and review it when adding services.

Use one inventory per read-only directory. The overview keeps the
coverage limitations of each input. A lockfile alone cannot confirm
the production build or that an affected function ran.

| Service | Inventory | Optional companion |
|---|---|---|
| Maven | `pom.xml` or `maven-deps.json` | None |
| Go | `go.mod` or `go-deps.json` | `go.sum` alongside `go.mod` |
| Rust | `Cargo.lock` with one local root and crates.io dependencies | Single-package `Cargo.toml` |
| PHP | `composer.lock` | `composer.json` |
| Ruby | `Gemfile.lock` with a single RubyGems source | `Gemfile` |
| .NET | `packages.lock.json` | One `.csproj`, `.fsproj` or `.vbproj` |
| Bun | `bun.lock` and a matching single-root `package.json` | None |

DepReach uses declared package identities and recorded edges. It
does not execute Gemfiles or parse companion .NET project files.
For PHP it can also match [Composer root requirements](#composer-dependency-paths).
Missing edges, conflicting
project files and shared workspace configuration can prevent the entire
set of draft jobs from being generated. The default scans development
dependencies too. With `--omit-dev`, Cargo, Bundler and NuGet report
their inability to separate scopes. The Composer and Bun inventories must
still contain a consistent runtime set after filtering. A Bun service
requires a path from the root to each supported registry slot. An
unresolved peer or additional package manager can prevent selection.

The scanner neither invokes a build tool nor
requests a release from a package registry. The selected advisory source
and optional risk feeds still apply. The Action passes `scan-directory`
to the CLI as `--scan-directory`. Reproduce the search job locally with
`depreach ci . --scan-directory services/search -o .depreach-ci/search`.
The CLI checks service membership and the inventory again at scan time.
The service path is included in SARIF and preserved by `watch`.

Use this only for services that can build and run tests in isolation.
Cross-service compatibility and changes to shared code require their
own checks. Detection accepts one to eight disjoint directories under
the root, including the read-only services. Use up to four
path segments with ASCII letters, digits, hyphens and underscores.
Each segment starts with a letter or digit. The generator declines
ambiguous layouts, including nested projects, a root lock file alongside
services, workspaces, multi-module POMs, local Go replacements,
incomplete discovery and unsupported test profiles. The read-only scan
remains available. Revisit the generated workflows when services change.

### Single workflow setup

Use `--write` to create a new file. GitHub uses
`.github/workflows/depreach.yml` and read-only permissions. On PRs,
`--new-only` reserves an unused base directory, checks out the base SHA
and restricts the threshold to new findings. A manual run checks the
whole inventory. The optional draft mode uses a separate invocation of
`init` with `--draft-image "$DEPREACH_CHECK_IMAGE"`. It generates a
manual default-branch workflow in `.github/workflows/depreach-updates.yml`
with write permissions and registry searches for Python and npm.
For a single root `requirements.txt`, the
[built-in Python profile](AUTOFIX.md#built-in-python-checks) needs no custom checker image.

```bash
depreach init /path/to/checkout --action-sha "$DEPREACH_ACTION_SHA" --python-draft unittest
```

The generated draft workflow enables PyPI metadata and wheel downloads,
pulls a pinned image and runs both copies in separate containers. The
default `--fail-on never` allows verification even when the initial scan
reports findings. A stricter threshold can stop this job before it prepares
a draft. Set the blocking threshold in the separate read-only PR workflow.
See [draft delivery](AUTOFIX.md#delivery-to-a-draft-pull-request).
Use `--node-draft` for a single npm or pnpm project. In read-only or
custom-image GitHub workflows, describe the deployment environment with
`--node-version 22.14.0 --target-os linux --target-cpu x64 --libc glibc`
when applicable. These values determine npm environment constraints.
The scanner does not guess the deployment platform from the runner.
No command commits the file, enables a schedule or contacts a CI provider.

GitLab uses `.gitlab-ci.yml` for new pipelines. When that file exists,
`--write` creates `depreach.gitlab-ci.yml` and prints the
[local include](https://docs.gitlab.com/ci/yaml/#includelocal) to merge.
The include uses [the .pre stage](https://docs.gitlab.com/ci/yaml/#stage-pre).
It needs a regular stage with a job in the parent workflow. The Docker
runner must permit the image's non-root user to write job artifacts.

## GitHub Actions

To inspect dependencies declared by workflows themselves, use the separate
[GitHub Actions inventory](GITHUB_ACTIONS.md). It reads YAML and can check
approved public release mappings with OSV.

Save the workflow below as `.github/workflows/dependency-review.yml` in
your repository. Commit it and open a pull request. GitHub loads the
[root Action](../action.yml) directly from the
[v0.3.5 commit](https://github.com/akiracrying/DepReach/commit/ac3418805724166463a55cc0d6ede94fb480ab30).
The full commit SHA keeps the code fixed when `main` moves. Review a new
commit before changing the pin.

This example needs a hosted Linux runner with network access for setup and
VDB updates. It requires only `contents: read`. No Marketplace installation,
package registry account, AI key or write token is required.

```yaml
name: Dependency review
on: [pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
      - id: depreach
        uses: akiracrying/DepReach@ac3418805724166463a55cc0d6ede94fb480ab30
        with:
          fail-on: critical
```

Open the **Dependency review** run, select **scan** for the summary and
download the report from the run's artifacts. This example checks the full
supported inventory. A Critical finding fails the job even when no fix is
available. Missing coverage can still leave a passing check. Set
`require-complete: 'true'` to fail on coverage gaps.

| Setup | Severity policy | Additional behavior |
| --- | --- | --- |
| Root Action with no inputs | `fail-on: never` reports findings without failing on severity. Setup and scan errors can still fail the job. | VDB lookup, no SCA brief, AI off and no repairs |
| PR example above | Explicit `fail-on: critical` | Read-only scan on pull requests |
| [Generated workflows](AUTOPILOT.md#first-run) from `depreach init . --sca` | Critical by default | The read-only check includes an SCA brief, requests a local AI preview on PRs and checks artifact uploads. A separate maintenance workflow can open draft PRs on trusted runs. |

Choose one setup to avoid duplicate checks. Make the PR check required
in repository rules to gate merges. A PR check alone cannot block a
separate publisher. To [block a release](AUTOPILOT.md#block-a-release),
run the check for the revision being published and make the publishing
job depend on its success with `needs`.

Later steps in this job can read `steps.depreach.outputs.exit-code` and
`steps.depreach.outputs.report-path` for the scanner status and temporary
report directory. Use `steps.depreach.outputs.artifact-name` for the upload
name and `steps.depreach.outputs.artifact-id` to confirm storage. A name
alone does not confirm upload. The ID is empty if the upload failed.

The [composite action](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action)
installs its own trusted source in an isolated environment, writes a job
summary and attempts artifact upload even when the policy fails. The step
returns the scanner's exit code. The artifact includes SARIF for downstream
tools. No Code Scanning write permission is needed. Avoid running `uses: ./`
from an untrusted pull request. Never pass a write token to a PR scan.
The option `advisories` points to an absolute, trusted local snapshot.
It replaces the advisory lookup. The scanner stays offline unless you
enable `allow-pypi` or `allow-npm` explicitly. Installation of the action
still needs its build and runtime dependencies.

To gate only new findings, add the following checkout *after* the main
checkout and replace the DepReach step with the one below. Use the same
reviewed commit in both examples.

```yaml
      - name: Reserve an unused base checkout path
        shell: bash
        run: |
          test ! -e "$GITHUB_WORKSPACE/.depreach-base"
          test ! -L "$GITHUB_WORKSPACE/.depreach-base"
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: .depreach-base
          persist-credentials: false
      - id: depreach
        uses: akiracrying/DepReach@ac3418805724166463a55cc0d6ede94fb480ab30
        with:
          base-root: ${{ github.workspace }}/.depreach-base
          new-only: 'true'
          fail-on: high
```

The base directory is excluded from discovery in the head checkout. Both
sides use the same provider instance and cached package lookups. A change
in coverage blocks the new-only gate. A package that remains affected by
the same advisory after a version change is still listed in the report.

## GitLab and other runners

For a Critical release gate and a local agent brief, follow the
[GitLab SCA guide](GITLAB.md). Set `DEPREACH_IMAGE` to an approved
[Linux CLI image](CONTAINER.md) pinned by registry digest. Preview either
job before adding `--write`.

```bash
# One read-only depreach-sca job with a Critical threshold
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE"

# Plain depreach-review job with an explicit High threshold
depreach init . --platform gitlab --image "$DEPREACH_IMAGE" --fail-on high
```

The job clears the image entry point, invokes the isolated interpreter
from `/opt/depreach/bin` and uploads only the current job's report.
Use a fresh checkout. For shared or untrusted workspaces, write artifacts
to a fresh runner-owned path outside the checkout and upload only that run.
Treat artifacts as private project data. Package names, relative paths,
dependency edges and manually supplied mitigation text can be sensitive.

## Inputs and evidence

| Input | What is checked |
|---|---|
| `uv.lock` with `pyproject.toml` | A Python marker environment, selected groups, declared extras and recorded dependency edges |
| `poetry.lock`, `Pipfile.lock` and `requirements*.txt` | Versioned entries. Flat lists leave transitive coverage open. Plain pin previews use `requirements.txt` and `requirements-*.txt` |
| `pip-inspect.json` | Installed Python versions, requested roots and dependencies from a [pip inspect report](https://pip.pypa.io/en/stable/reference/inspect-report/). The saved environment supplies the markers |
| `npm-shrinkwrap.json` or `package-lock.json` v2/v3 with `package.json` | Installation locations, declared and alternate parents, supported semver ranges, peer and platform constraints. Shrinkwrap takes precedence |
| `pnpm-lock.yaml` v9 | Importers, versioned snapshots, peer contexts and recorded edges. [Update one shared version](AUTOFIX.md#update-one-shared-pnpm-version) in a supported single-project lock |
| `yarn.lock` | [Classic](https://classic.yarnpkg.com/en/docs/yarn-lock/) and modern Yarn resolutions. A sibling `package.json` helps establish direct dependencies. Local sources and unresolved peers leave gaps |
| `bun.lock` v1 | [Bun dependency paths](#bun-dependency-paths) from text locks. Registry copies stay distinct. Binary `bun.lockb` is unsupported |
| `deno.lock` v5 | [Deno selections](DENO_LOCK.md) with anonymous counts. Supply `--deno-build` to check approved npm versions, aliases and required paths. Add `--deno-sources` and `--deno-reviewed-targets` for [direct ESM calls](DENO_LOCK.md#review-deno-esm-calls). JSR packages and remote imports stay outside public npm lookup. |
| `purl-inventory.json` | [Approved package URLs](PURL_ADVISORIES.md) in a dedicated CycloneDX projection. Use `--purl-build` with `--offline --purl-advisories` for exact CocoaPods, CPAN, GitHub commit and LuaRocks records. Missing entries leave gaps. |
| `Podfile.lock` | [CocoaPods](COCOAPODS.md) for Objective-C and Swift. Supply `--cocoapods-build` with `--offline --purl-advisories` to check approved public specs. Local and private sources stay excluded. |
| `cpanfile.snapshot` | [Perl and Carton](CARTON.md). Supply `--carton-build` with `--offline --purl-advisories` to check CPAN distributions. Approved roots and module requirements determine the paths. |
| `shard.lock` | [Crystal and Shards](SHARDS.md). Use `--shards-build` with `--offline --purl-advisories` to check production paths, GitHub commits and version constraints in approved manifests. A flat lock supplies counts only. |
| `build.zig.zon` | [Zig source dependencies](ZIG.md). Use `--zig-build` and `--zig-archives` with `--offline --purl-advisories` to check selected GitHub commits, package hashes and lazy dependencies. The root manifest alone supplies counts. |
| `luarocks.lock` | [Lua and LuaRocks](LUAROCKS.md). Use `--luarocks-build` with `--offline --purl-advisories` for exact public revisions. The approval supplies roots and requirements per scope. Add `--lua-sources` and `--lua-reviewed-targets` for [direct runtime calls](LUAROCKS.md#review-runtime-calls). |
| `Cargo.lock`, `composer.lock`, `Gemfile.lock` | Recorded Rust, PHP and Ruby versions and available edges. An adjacent `Cargo.toml` is fingerprinted for [Rust updates](AUTOFIX.md#cargo-lock-updates). An eligible `composer.json` can establish [PHP dependency paths](#composer-dependency-paths) |
| `go.mod` | Versioned module declarations. `go.sum` alone does not select versions |
| `go-deps.json` | [Go package imports](#go-package-imports) from a build, with separate paths for packages in the same versioned module |
| `conan.lock` | [Approved Conan 2 selection](CONAN_BUILD.md) with separate host and build package IDs and direct edges. Requires an external graph and receipt. Add `--cpp-objects` and `--cpp-reviewed-targets` for [host calls](CPP_CALLS.md) |
| `vcpkg.json` | [Approved vcpkg installations](VCPKG_BUILD.md) with triplets, features and per-port revisions. Provide `--vcpkg-status`, `--vcpkg-build` and OSV data. Add `--cpp-objects` and `--cpp-reviewed-targets` for [port calls](CPP_CALLS.md) |
| `mix.lock` | [Elixir and Erlang Hex packages](HEX_LOCK.md) with required lock edges. Use [`--mix-build`](HEX_LOCK.md#approve-a-production-selection) with `mix.exs` to bind public production roots and package aliases. Use a selected set of OTP 27 modules to [review compiled Elixir calls](HEX_LOCK.md#review-compiled-elixir-calls). Optional links remain unresolved. |
| `rebar.lock` | [Erlang Rebar3 pins](REBAR_LOCK.md) and levels. Use `--rebar-build` for approved public Hex versions and optional parent edges. Without approval the report contains only counts and gaps. An approved graph and selected OTP 27 modules enable [compiled Erlang call review](REBAR_LOCK.md#review-compiled-erlang-calls). |
| `renv.lock` | [R package snapshots](RENV_LOCK.md) and OSV data for CRAN pins. Use `--renv-build` for approved roots and schema 2 for [Bioconductor releases](RENV_LOCK.md#approve-a-bioconductor-release). [Review namespace calls](RENV_LOCK.md#review-r-namespace-calls) with selected sources and a protected R 4.5 parse export. |
| `wordpress-inventory.json` | [WordPress extensions](WORDPRESS.md) with anonymous counts. Use `--wordpress-build` to check approved public plugin and theme releases, including inactive installations. Each kind has a separate OSV scope. |
| `apk-installed` | [Alpine inventory](APK.md) with anonymous counts. Supply `--apk-build` for release-specific origin advisories and concrete subpackage paths. Virtual providers remain unresolved. |
| `dpkg-status` | [Debian binary inventory](DPKG.md) with anonymous counts. Use `--dpkg-build` for release-specific source advisories and binary dependency paths. A source match cannot confirm affected binary contents. |
| `manifest.toml` | [Gleam packages](GLEAM.md) with anonymous counts. Use `gleam.toml` and `--gleam-build` to check approved public Hex releases and main or development paths. Preserve the lowercase filename on every platform. Add `--gleam-beams` and `--gleam-reviewed-targets` to [review compiled calls on OTP 27](GLEAM.md#review-compiled-gleam-calls). |
| `Manifest.toml` | [Julia v2 manifests](JULIA_BUILD.md) and aggregate counts. Supply `Project.toml`, `--julia-build` and OSV data for approved General versions and dependency paths. Add `--julia-sources`, `--julia-calls` and `--julia-reviewed-targets` for [method calls](JULIA_BUILD.md#review-julia-module-calls) |
| `cabal-plan.json` | [Cabal plan export](CABAL_BUILD.md) and aggregate counts. Supply `--cabal-build` and OSV data for approved Hackage unit paths and build roles. Add `--haskell-calls` and `--haskell-reviewed-targets` for [direct IO calls](CABAL_BUILD.md#review-haskell-io-calls) |
| `opam-switch.export` | [OCaml opam switch](OPAM_BUILD.md) selection counts. Supply `--opam-build` and OSV data for reviewed public versions and optional parent edges. Add `--ocaml-calls` and `--ocaml-reviewed-targets` for [typed OCaml calls](OPAM_BUILD.md#review-typed-ocaml-calls) |
| `pubspec.lock` | Dart and Flutter [hosted packages](https://raw.githubusercontent.com/dart-lang/pub/master/lib/src/source/hosted.dart) on pub.dev and its legacy host. Direct main and dev pins link to the root. Use an [approved Dart graph](PUB_BUILD.md) for transitive parents and separate main and dev paths. A [Dart review](DART_CALLS.md) follows resolved calls to approved functions. |
| `Package.resolved` | [SwiftPM formats 1–3](https://raw.githubusercontent.com/swiftlang/swift-package-manager/main/Sources/PackageGraph/ResolvedPackagesStore.swift) with exact release pins from GitHub HTTPS repositories. Branches without a release, other sources and missing parent edges leave gaps. Add [SwiftPM selection evidence](SWIFT_BUILD.md) to trace pinned packages and [Swift SIL](SWIFT_CALLS.md) for reviewed calls. |
| `packages.lock.json` | NuGet package identities where recorded. A single NuGet v1 lock can opt into [offline patch updates](AUTOFIX.md#nuget-patch-updates-for-net-8) |
| `gradle.lockfile` | Maven coordinates by configuration. [Review runtime selections](GRADLE_BUILD.md) with `--gradle-graph` and `--gradle-build` for one trusted export. |
| `maven-deps.json` | [Maven dependency tree](#maven-and-nuget-build-exports) with one path per recorded occurrence |
| `project.assets.json` | [NuGet restore graph](#maven-and-nuget-build-exports) with separate targets for each framework and runtime |
| `pom.xml` | Maven declarations including simple local properties and managed versions. Parent inheritance, mediation and imported BOMs can change the resolved set |
| `packages.config`, `*.csproj`, `*.fsproj`, `*.vbproj` | NuGet declarations. Project references require a single exact version such as `[1.2.3]`. A sibling NuGet lock takes precedence over project files |
| `spdx.json`, `*.spdx.json` | SPDX 2.2 or 2.3 JSON with versioned package URLs, including a GitHub `sbom` envelope |
| `cyclonedx.json`, `*.cdx.json`, `*.cyclonedx.json` | Imported CycloneDX JSON with versioned package URLs |
| `sbom.json`, `*.sbom.json`, `bom.json` | Select SPDX or CycloneDX from the document. Conflicting formats are rejected |

Use a [GitHub dependency export](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/export-dependencies-as-sbom)
or your build's SPDX JSON. DepReach uses package-manager PURLs and the
explicit [SPDX dependency relationships](https://spdx.github.io/spdx-spec/v2.3.1/relationships-between-SPDX-elements/).
`DEPENDS_ON` and `DEPENDENCY_OF` have opposite directions. A `CONTAINS`
relationship cannot establish a dependency path. An unclear root, missing
package identity or external document reference leaves gaps. The scanner
does not follow links or infer runtime reachability from these records.

A `pyproject.toml` containing only recognized test, formatting, lint or
type-checker settings does not require a separate Python lock. Unknown
tools, project metadata and dependency groups keep a missing lock visible.
Discovery skips linked entries, virtual environments, installed package
directories and common build outputs. The exact exclusions are recorded in
`summary.json`. The walk is bounded to 250,000 entries, 500 inputs and 48
levels. Recognized unsupported manifests appear in `skipped`. Unknown file
formats can still be absent from the report. Multiple inputs describing a
single application are separate observations. Counts aggregate per input.

Use `--omit-dev` where the format distinguishes development dependencies.
`--python-version 3.11.9` selects Python release markers. Other Python markers
come from the scanner host. The npm options `--target-os linux --target-cpu x64
--libc glibc --node-version 22.14.0` describe the target independently.
A complete inventory here means coverage of the modeled input. The scanner
does not certify the deployed runtime. Findings use `unsupported` with
`is_reachable: null`. The [Python source analysis](PYTHON_REACHABILITY.md)
command is separate and should run only on a trusted checkout.
The [npm](NPM.md#reviewed-targets) and [Python](PYTHON_REACHABILITY.md#reviewed-python-targets-in-ci)
review modes optionally add version-specific static evidence.
For a single Python pin file, [compare reviewed targets with a trusted test report](PYTHON_REACHABILITY.md#compare-a-reviewed-target-with-test-coverage)
to distinguish function body lines from a module import. The policy still
checks all matching advisory versions.

The [Pub](https://raw.githubusercontent.com/package-url/purl-spec/main/types/pub-definition.json)
and [Swift](https://raw.githubusercontent.com/package-url/purl-spec/main/types/swift-definition.json)
package URLs carry the identities used for rechecks. When choosing `--source osv`,
remember that [SwiftURL package names](https://ossf.github.io/osv-schema/)
include the GitHub owner and repository, even for private libraries.
DepReach constructs `https://github.com/OWNER/REPOSITORY` from the
accepted components. Use a local snapshot or VDB if this must stay private.
The scanner never follows the repository URL.

For a [TypeScript entry under Node 24](NPM.md#typescript-entries-under-node-24),
use `--npm-typescript node24-strip` in a dedicated static npm scan with
explicit entry files. Keep runtime coverage in a separate run.

For npm, [compare a reviewed function with a Node coverage file](NPM.md#compare-a-reviewed-npm-target-with-node-coverage)
using `--npm-coverage` and `--npm-coverage-root`. The results are specific
to one test process and one installed copy. Use a separate read-only run.

### Discover a call entry point

Use this development feature with **one root project** and an approved
review directory outside the checkout and report output. Install the trusted
DepReach wheel with the `node` extra for npm. The Action includes that extra.
The scanner reads code as data. It does not import the application, run its
scripts, download package sources or generate a target catalog.

```
reviewed.json   reviewed advisory targets for the package versions
archives/       matching Python wheels or npm tarballs
typescript.json optional Node 24 profile, incompatible with coverage
coverage.json   optional coverage.py JSON or raw V8 JSON from one test run
installed/      required with coverage.json, omitted without it
```

Put these items directly at the artifact root. The [catalogs and source
archives](#attach-reviewed-evidence) follow the same rules as explicit
review. The following scan also uses a local advisory snapshot.

```bash
depreach ci . --offline --advisories /trusted/advisories.json \
  --reachability-dir /trusted/review --output .depreach-ci/paths-1
```

| Root input | Selected candidate | Examples needing an explicit choice |
| --- | --- | --- |
| Pinned `requirements.txt` | One `[project.scripts]` entry such as `launch = "app:main"` in a script-only `pyproject.toml` with optional project name and version. Otherwise use a synchronous `main` callable without required arguments in exactly one `app.py` or `main.py` in the root or `src/`. | Several scripts, ambiguous module names, unsupported script guards or a callable requiring arguments. |
| `package-lock.json` or `npm-shrinkwrap.json` with `package.json` | A single local JS, CJS or MJS entry from `main` or `bin`. Without those declarations, exactly one of `index.js`, `main.js`, `main.cjs` and `main.mjs`. | Conditional exports, `module`, a start script or competing entry points. |
| Same npm inputs with `typescript.json` in the trusted directory | One `.cts`, `.mts` or `.ts` entry from `main` or `bin`. Without those declarations, one root file named `index` or `main` with one of those extensions. | Mixed JS and TS defaults or a `.ts` file lacking an explicit module type in the nearest package.json. |

Use [explicit entries](#attach-reviewed-evidence) for other supported layouts.
An extra service, an unsupported package manifest or a missing catalog can
block the review. Run inventory separately for a multi-project checkout.
The CLI returns 2 for invalid configuration or ambiguous discovery and 4
for failed scans such as a malformed catalog. Inspect the error stage in
`summary.json` when present. A valid review can still have unknown results.

#### Select a TypeScript entry in a trusted build

For applications using [Node 24 type stripping](NPM.md#typescript-entries-under-node-24),
prepare `reviewed.json` and `archives/` as usual. Put this small file
beside them in the trusted directory **before sealing**. Leave out
`coverage.json` and `installed/`.

```bash
REVIEW="$RUNNER_TEMP/depreach-reviewed"
printf '%s\n' '{"schema_version":1,"typescript_profile":"node24-strip"}' > "$REVIEW/typescript.json"
```

The application cannot select this profile with a file in its own checkout.
Use the [seal and verify commands](#seal-a-review-artifact) below with an
exact Node 24 target. The schema 2 receipt binds the marker bytes, the
profile and the original source files. A change to the entry, marker or
approved Node version requires a new approval. JavaScript and Python builds
without the marker keep schema 1.

The [generated GitHub job](#generate-a-read-only-github-job) reads the profile
from the approved upload. Use a reviewed Action revision with support for
this profile. Check `evidence_provenance.typescript_profile` and
`projects[0].static_evidence.typescript_profile` for `node24-strip` in
`summary.json`. The verifier checks the original build inputs. The scanner
can still return `unknown` for unsupported code.

#### Seal a review artifact

The generated job requires an artifact from a trusted build and a separately
approved SHA-256 digest. The local `--reachability-dir` command also accepts
an unsealed directory for manual analysis. Unsealed inputs have no verified
build status. An existing `provenance.json` always requires approval.

1. In a trusted build, select the exact commit and prepare a fresh directory
   outside the application. Include only the reviewed catalog, archives and
   optional coverage pair or TypeScript marker listed above. Catalog references identify the
   reviewed advisory mappings. The command never fetches references, turns
   candidate symbols into reviewed targets or executes package code.
2. Provide every selected Python pin and its matching wheel in the catalog.
   For npm, provide the matching registry tarballs in the [archive cache
   layout](NPM.md). Repeated installations of the same archive share one
   file but retain separate instance IDs. Workspace, bundled and unsupported
   registry sources require a different review. Avoid secrets, unrelated
   files and filesystem links. Keep only the installed files needed for
   coverage and preserve their relative paths.
3. Use trusted build metadata. For example, on an Ubuntu GitHub runner
   where the npm build target is Node 24.22.3, Linux x64 and glibc, run

```bash
set -eu
REVIEW="$RUNNER_TEMP/depreach-reviewed"
depreach evidence seal "$GITHUB_WORKSPACE" --reachability-dir "$REVIEW" \
  --repository "$GITHUB_REPOSITORY" --revision "$GITHUB_SHA" --run-id "$GITHUB_RUN_ID" \
  --target-os linux --target-cpu x64 --libc glibc --node-version 24.22.3
```

For Python, replace the four npm options on the last line with
`--python-version 3.11.18` for that target or omit them to use the build
interpreter. The effective Python marker environment must match on the
consumer. Keep the runner image and interpreter consistent across jobs.
For non-Linux npm builds omit `--libc`.

The command writes `provenance.json` exclusively and prints its
`manifest_sha256`. Keep this digest with the approval record **outside**
the artifact. Upload the entire directory from the trusted build, preserving
every approved file including required hidden files. Inspect the staged
contents before enabling hidden file uploads. Do not copy a digest from a
downloaded artifact into the approval record.

The receipt binds repository, commit, run ID, target, inventory and
installation identities, selected entry, first-party sources and module
lookup names, catalog, archives and optional test inputs. Each tree allows
50,000 visited entries, 20,000 bound files, 64 MiB per read file and
512 MiB total. The digest offers integrity relative to the approval. The
operator must still verify the producer and the selected checkout. A
matching digest cannot authenticate the build system on its own.

To check a restore, set `BUILD_RUN` and `APPROVED_SHA256` from the
independent record and `REVIEW` to the restored directory. The consumer
uses the original build run ID even when it runs in a later workflow.

```bash
depreach evidence verify "$GITHUB_WORKSPACE" --reachability-dir "$REVIEW" \
  --repository "$GITHUB_REPOSITORY" --revision "$GITHUB_SHA" \
  --run-id "$BUILD_RUN" --sha256 "$APPROVED_SHA256"
depreach ci "$GITHUB_WORKSPACE" --reachability-dir "$REVIEW" \
  --evidence-repository "$GITHUB_REPOSITORY" --evidence-revision "$GITHUB_SHA" \
  --evidence-run-id "$BUILD_RUN" --evidence-sha256 "$APPROVED_SHA256" \
  --offline --advisories /trusted/advisories.json -o "$RUNNER_TEMP/review-report"
```

Use a fresh output directory outside the project. Without `-o`, approved
scans use a new temporary directory. Explicit target overrides must agree
with the sealed target. A malformed receipt or mismatched approval stops
the CLI with code 2 before scanning. Input changes detected during analysis
fail the scan with code 4. Check `evidence_provenance.status` in
`summary.json` for `verified`. A verified input can still yield unknown
call or test evidence. Keep builds immutable during review.

#### Select a sealed build from a local store

Use this option in a read-only `depreach ci` job for one supported Python
or npm root. A trusted producer can approve several revisions together.
The runner supplies the repository and full commit it actually checked
out. DepReach looks up the original build run ID and receipt digest locally.
It does not query Git, download a build or choose the latest run.

1. [Seal each build](#seal-a-review-artifact). Copy its complete directory
   to `$STORE/<manifest_sha256>/`, using the digest printed by the seal
   command. This places `provenance.json` directly inside that directory.
2. Write `$STORE/index.json` from trusted build records. The following
   example shows the exact shape. Replace all four example values with
   those of the approved build.

```json
{
  "schema_version": 1,
  "builds": [
    {
      "repository": "lab/service",
      "revision": "0123456789abcdef0123456789abcdef01234567",
      "run_id": "438",
      "manifest_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ]
}
```

3. On the trusted producer, review the repository, revision, run and
   receipt digest together. Run `sha256sum "$STORE/index.json"` there.
   Deliver the first field as `APPROVED_INDEX_SHA256` through a protected
   CI setting independent of the store and checkout. Hash the exact bytes,
   including the final newline. Renew the approval after any edit.
   Computing the expected hash from the runner's copy would let a replaced
   index approve itself.

On the consumer, mount the store read-only. Set `CHECKOUT`, `STORE`,
`ADVISORIES` (local advisory JSON) and `REPORT` (a fresh output directory)
to absolute paths. Keep the checkout, store and output separate, without
links or redirects. Set `REPOSITORY` and `REVISION` from trusted CI metadata
for this checkout. For a merge checkout use the actual merge commit.

```bash
set -eu
depreach ci "$CHECKOUT" --offline --advisories "$ADVISORIES" \
  --evidence-store "$STORE" --evidence-index-sha256 "$APPROVED_INDEX_SHA256" \
  --evidence-repository "$REPOSITORY" --evidence-revision "$REVISION" \
  --output "$REPORT" --fail-on any
```

The index accepts strict UTF-8 JSON up to 1 MiB with 1 to 4,096 entries.
Duplicate keys, extra fields (including paths) and malformed entries
anywhere invalidate it. Use `owner/repository`, a nonzero 40-character
lowercase hexadecimal commit, a positive decimal run ID **string** of up
to 16 digits without leading zeros, and 64 lowercase hexadecimal digits
for each SHA-256. Exactly one entry must match both repository and revision
case-sensitively. Only the selected build undergoes receipt and input checks.

Supply each of the four evidence flags once. Omit `--reachability-dir`,
`--reviewed-evidence`, `--evidence-run-id` and `--evidence-sha256`.
Run repairs separately. A missing or ambiguous match, invalid index pin,
conflicting flags or failed initial build verification exits 2 before
scanning. There is no fallback to another build or an inventory-only scan.
A failed final verification exits 4. Discard incomplete results.

With the example policy, a finding exits 1 even when the build verifies.
Inspect `evidence_provenance` in `summary.json` for `status: verified`,
`run_id`, `revision` and `manifest_sha256`. The latter identifies the
receipt. The index digest is a separate input. Verification leaves runtime
conditions unresolved. For example, moving a build can leave absolute V8
script URLs unmatched and test evidence `unknown`.

#### Generate a read-only GitHub job

```bash
depreach init . --reachability --ai-preview --ai-scope reachability
```

Preview first. With a source installation include `--action-sha` and the
reviewed 40-character revision containing this feature. Add `--write` to
create `.github/workflows/depreach-reachability.yml`. The standalone job
defaults to manual runs and `--fail-on never`. Add `--daily` to request
05:47 UTC. With `--autopilot --reachability` the separate review is daily,
uses the chosen severity threshold (default `high`) for the full scan and
never receives draft permissions. No review runs on PRs or forks. Both
manual and scheduled review jobs require the default branch.

1. Select an artifact from a **trusted build in the same repository**.
   Verify its workflow, commit, dependency versions, target platform and
   reviewed inputs before approval. Anyone with access to that artifact
   may see its sources and test data. Never use a PR-provided artifact.
2. [Seal the review](#seal-a-review-artifact). Set repository variables
   `DEPREACH_EVIDENCE_RUN_ID` and `DEPREACH_EVIDENCE_ARTIFACT_ID` to the
   approved numeric IDs and `DEPREACH_EVIDENCE_SHA256` to the approved
   digest of `provenance.json`. Refresh all three after rebuilding or
   expiration. The generated job obtains the repository and current commit
   from GitHub. Regenerate older workflows in a clean location and compare
   the YAML before replacing them. Setup never changes repository settings.
3. Use relative coverage.py paths. For V8 collect the test under
   `$RUNNER_TEMP/depreach-reviewed/installed` on a runner with the **same
   absolute path** as the consumer. GitHub restores the artifact to
   `$RUNNER_TEMP/depreach-reviewed`. A changed file URL cannot match by
   suffix. Omit both optional items for a static-only review.
4. Inspect the job summary, `index.html`, `findings.json` and
   `results.sarif`. Look for `entrypoint_discovery` in `summary.json`.
   Separate `reviewed_static_evidence` and `test_evidence` describe the
   supported calls and test observations per finding. Check each copy of
   a package. A call to one copy leaves other copies unconfirmed.
   `complete_for_inputs` describes the inventory. Test evidence can still
   be incomplete and runtime conditions remain unverified.

The generated job checks report upload independently of scan policy.
`--ai-preview` adds an [offline request preview](AI_REVIEW.md#review-paths-and-test-observations).
With autopilot, `--ai-scope reachability` restricts previews to this job.
`--ai-scope dependencies` selects dependency previews in the ordinary checks
and leaves this job's AI off. No generated job needs a model credential.

### Attach reviewed evidence

Use `reviewed-evidence` to connect a trusted test run to one root project in a
read-only job. DepReach reads a JSON file from outside the application checkout.
It expands the file into the same inputs as the individual review flags.
Prepare the files in a trusted build step. Do not select the descriptor or
archives from an untrusted pull request. The scanner neither installs the
application nor collects coverage.

For a root `requirements.txt` project, a file named `bundle.json` might contain

```json
{
  "schema_version": 1,
  "ecosystem": "pypi",
  "entrypoints": ["app.main"],
  "targets": "reviewed.json",
  "archives": "wheels",
  "coverage": {"report": "coverage.json", "root": "site-packages"}
}
```

Use [the Python catalog and matching wheels](PYTHON_REACHABILITY.md#reviewed-python-targets-in-ci).
The optional [coverage.py report](PYTHON_REACHABILITY.md#compare-a-reviewed-target-with-test-coverage)
refers to the installed package tree from that test run.

For a root `package-lock.json` or `npm-shrinkwrap.json` use
[the npm catalog and matching tarballs](NPM.md#reviewed-targets) with an
optional [raw V8 report](NPM.md#compare-a-reviewed-npm-target-with-node-coverage).
Its root is the tested project including `node_modules`. Preserve the paths
recorded by V8. Copying an installation without preserving its file URLs
may leave observations unknown.

```json
{
  "schema_version": 1,
  "ecosystem": "npm",
  "entrypoints": ["main.cjs"],
  "targets": "reviewed.json",
  "archives": "archives",
  "coverage": {"report": "coverage/v8.json", "root": "installed"}
}
```

Omit the whole `coverage` object for static analysis alone. For an explicit
TypeScript entry, use a schema 2 npm descriptor outside a sealed directory.
The profile belongs in the descriptor. Do not mix it with coverage, separate
entry flags or `--npm-typescript`. This local review has no verified build
status. Use [the protected marker](#select-a-typescript-entry-in-a-trusted-build)
and `--reachability-dir` when verifying an approved artifact.

```json
{
  "schema_version": 2,
  "ecosystem": "npm",
  "typescript_profile": "node24-strip",
  "entrypoints": ["main.cts"],
  "targets": "reviewed.json",
  "archives": "archives"
}
```

Paths other than entry points are relative to the descriptor's directory.
Keep every resource
outside both the application checkout and the scan output. Use simple ASCII
names with letters, digits, dot, underscore or hyphen and forward slashes.
Links, parent traversal, duplicate fields and descriptors over 64 KiB are rejected.

For a local run with a trusted OSV snapshot, use

```bash
depreach ci . --offline --advisories "$TRUSTED/advisories.json" \
  --reviewed-evidence "$TRUSTED/bundle.json" -o "$REPORT"
```

In an existing GitHub Actions job with `contents: read`, add this step
after checkout and trusted evidence preparation. Replace the placeholder
with a reviewed commit SHA. The Action installs DepReach with its Node
parsers for both kinds of descriptor.

```yaml
- uses: akiracrying/DepReach@REVIEWED_COMMIT_SHA
  with:
    reviewed-evidence: ${{ runner.temp }}/review/bundle.json
    advisories: ${{ runner.temp }}/review/advisories.json
    fail-on: high
```

Use a separate job for comparisons, proposals, verification or GitHub drafts.
An invalid descriptor exits with code 2. A missing matching root manifest,
extra projects or skipped inputs stop the scan with code 4. A changed module
can leave the observation `unknown`. A reported line, a V8 count or lack of a
test observation never closes the risk, establishes exploitability or
changes the severity gate. Check `findings.json`, the HTML report and SARIF.

### Bun dependency paths

Commit the [Bun text lockfile](https://bun.com/docs/pm/lockfile) and the
matching `package.json`. Run `depreach ci . -o reports/bun`. The reader
accepts comments and trailing commas in the lock, keeps supported registry
versions and records one component per slot. It never runs Bun, fetches a
locator or executes an install script. An adjacent `bun.lock` or `bun.lockb`
also blocks npm edits to that project, including when the entry is a broken
link.

For a single matching root, the nearest matching slot must also satisfy the
declared package name or alias and version range. If a parent needs `leaf@1`
and its own slot contains `leaf@2`, a top-level `leaf@1` cannot explain that
edge. Review `dependency_paths` in `findings.json`. A missing, malformed or
stale manifest leaves registry versions visible without a confirmed root
path. Multi-workspace locks, custom sources, peer resolution and platform
conditions can also leave gaps. `--omit-dev` retains uncertain entries.

This is a read-only inventory. `bun_installation_not_verified` keeps coverage
partial even for a resolved path. The path alone cannot show whether the
package was installed or called. `watch` rechecks the saved graph against
its input digests, scope and recorded gaps. Keep reports from trusted jobs
since those checks do not authenticate the producer.

### Composer dependency paths

Keep `composer.json` and `composer.lock` together. Run `depreach doctor .`
to check the inputs and `depreach ci .` to include paths in the report.
For example, if the application requires `example/bridge` and its locked
version requires `example/leaf`, a finding on the leaf can show both packages.
`--omit-dev` excludes development packages. DepReach checks consistency
across both groups before selecting the runtime graph.

The scanner compares the [Composer content hash](https://github.com/composer/composer/blob/main/src/Composer/Package/Locker.php)
on supported fields and checks the requested versions against the lock.
The hash checks whether the files agree. It cannot authenticate either file.
Both inputs get separate SHA-256 digests. The saved `composer_graph` summary
includes direct, transitive and development counts. Development is a subset
of the first two counts. `watch` checks that the saved components, scopes,
edges, counts and input digests agree before reconstructing paths.

The first profile accepts up to 4,096 stable library versions, 32,768
requirements and a 1 MiB manifest. It handles exact three-part versions,
`*` and numeric [caret, tilde and wildcard ranges](https://getcomposer.org/doc/articles/versions.md).
Only ordinary `require` edges and [root development requirements](https://getcomposer.org/doc/04-schema.md#require-dev)
can establish a path. Packages may omit source details or specify matching
GitHub Git and ZIP references. Custom repositories, virtual providers,
replacements, plugins, aliases, cycles and complex constraints are outside
the profile. Stale or unsupported inputs keep the locked versions and a
visible gap. The read-only service selector rejects conflicting inputs.
A lock without a hash can still provide inventory alone.

Coverage remains partial. PHP, extensions, installed files and runtime
calls are unverified. Scanning never runs Composer or application scripts.
An independent [Composer update job](AUTOFIX.md#composer-patch-updates)
can use a pinned resolver with approved ZIPs. Its rescan keeps other
affected packages visible even if the selected patch passes.

For a separate [PHP static call review](PHP_CALLS.md), provide
`--php-reviewed-targets` and `--php-sources` with the `php` extra.
The review binds class files to production PSR-4 declarations and exact
source revisions. The full lock remains in scope for policy.

For one pure Ruby Bundler selection, [review Ruby singleton methods](RUBY_CALLS.md)
with `--ruby-reviewed-targets` and `--ruby-sources`. Install the `ruby`
extra to parse the approved definitions without loading the gems.
RubyGems numeric advisory ranges compare trailing zeros consistently.
A separate [Bundler patch job](AUTOFIX.md#bundler-patch-updates)
can verify the entire lock and rescan a single patch using approved
archives and a trusted Ruby executable. Test both snapshots before applying.

For Dart, use a separate [Pub patch job](AUTOFIX.md#dart-pub-patch-updates)
with `--pub-releases`, `--pub-archives` and `--pub-dart`. Inspect the
approved requirement graph and the rescan before testing the change.
An ordinary Pub scan needs no SDK. The patch job does not support Flutter.

For [Yarn Classic](AUTOFIX.md#yarn-classic-patch-updates), supply
`--yarn-releases`, `--yarn-archives`, `--yarn-node` and `--yarn-cli`
in a dedicated offline job. Compare the original and proposed graphs and
the advisories that remain. Require a passing `--verify-image` check on
both project snapshots before applying. A competing lock prevents the job
from selecting a project. Modern Yarn remains inventory-only.

### Maven and NuGet build exports

The development CLI also supports a [JVM bytecode review](JVM_CALLS.md)
with `--jvm-jars` and `--jvm-reviewed-targets` for one Maven export.
For [Gradle runtime calls](JVM_CALLS.md#use-a-gradle-runtime-classpath), add both
Gradle flags and approve the ordered classpath with a schema 2 JVM review.
For Java, Kotlin and Scala use the compiled main and target descriptors.
The [compiler examples](JVM_CALLS.md#kotlin-and-scala) explain forwarders,
synthetic bridges and the limits of default argument analysis.
For [compiled Clojure](JVM_CALLS.md#compiled-clojure), use the same flags
and preserve the exact linking mode in the approved build. A Var lookup
or a namespace load alone leaves the target unresolved.
For [Groovy](JVM_CALLS.md#compiled-groovy), approve the exact compiled
overload. Inspect generated method flags and dynamic call gaps separately.
The inventory steps below work without JARs.

For one NuGet restore, [review managed calls](DOTNET_CALLS.md) with
`--dotnet-il` and `--dotnet-reviewed-targets`. The call result names
one selected framework and optional runtime identifier. For
[F# and Visual Basic](DOTNET_CALLS.md#f-and-visual-basic-entries), check
the compiled entry name and token before approving the capture.

For Rust, [inspect the selected Cargo graph](CARGO_BUILD.md) with
`--cargo-metadata` and `--cargo-build`. A filtered export adds target,
features and dependency scopes while policy still covers the full lock.
To [trace Rust calls](RUST_CALLS.md), also provide `--rust-reviewed-targets`
and `--rust-sources` with the `rust` extra installed.

Scan a trusted build's exported dependency data to see which direct
requirement led to a matching version. DepReach discovers both filenames
automatically. It reads JSON locally and never invokes Maven, MSBuild or
NuGet. The export can be copied into a separate scan directory. Keep its
provenance with the corresponding commit, configuration and build job.
Do not upload raw build inputs to a public report. They can contain local
paths and internal feed names.

For Maven, generate a fresh, unfiltered [JSON tree](https://maven.apache.org/plugins/maven-dependency-plugin/examples/tree-mojo.html)
in your trusted build. Use the default non-verbose mode. For example, run
this command in each module with the [reviewed plugin version](https://maven.apache.org/plugins-archives/maven-dependency-plugin-3.9.0/tree-mojo.html).

```sh
mvn org.apache.maven.plugins:maven-dependency-plugin:3.9.0:tree \
  -DoutputType=json -DoutputFile=maven-deps.json
```

The scanner records the declared scope of each occurrence. `--omit-dev`
skips Maven test subtrees. Separate parents, classifiers and artifact types
remain distinguishable. A match for a group and artifact can require
review of a specific variant. The JSON alone cannot prove which export
filters were applied, so coverage stays partial. Conflicting versions are
reported separately. An unresolved parent breaks the path through it.

For .NET, scan the `obj/project.assets.json` file after your trusted
[NuGet restore](https://learn.microsoft.com/en-us/nuget/concepts/dependency-resolution).
The v3 reader compares target entries with library identities, connects
the project's package declarations and follows the recorded dependency
edges. It distinguishes targets such as `net8.0` and `net8.0/linux-x64`.
Ambiguous versions, project references and unknown constraints can leave
unlinked packages. A restore error prevents use of the paths. The file
alone does not reliably separate development dependencies. Keep it in the
build workspace and regenerate it after changing inputs or targets.

Run `depreach doctor .` and `depreach ci . -o reports/build-review` as
usual. `resolution_graph` in the project summary counts direct, transitive
and unlinked occurrences. HTML, JSON and SARIF show the target or scope
on the affected dependency paths. A `watch` recheck reuses validated
target identities and connected Maven paths. It cannot confirm that a
later build used the same inputs.

The [review plan](AUTOFIX.md#maven-and-nuget-review-plans) names a direct
dependency to check when the path supports that conclusion. Look in
`project-NNNN/plan.json` for scope, target, alternate parents and reasons
to withhold a version hint. A hint alone leaves the risk open.

Each export is an independent input alongside any discovered declarations
and locks. A stale export cannot suppress their findings. A version
recorded in more than one input can produce more than one finding.
The scanner does not select a winning build, infer runtime calls or
automatically change projects from these exports. A separate [NuGet
update mode](AUTOFIX.md#nuget-patch-updates-for-net-8) checks a C# project
and lock against trusted local packages. To check a single root POM
against trusted POM and JAR files, use the [local Maven update mode](AUTOFIX.md#maven-patch-updates-from-a-local-repository).

### Go package imports

The [Go command](https://pkg.go.dev/cmd/go#hdr-List_packages_or_modules)
can describe which packages a build selects. Export that information in
your existing trusted build environment. Keep the same target, tags and
package arguments as the build. Go can resolve modules and use credentials
there. The scanner only reads the resulting file.

```bash
mkdir build-inputs
go list -deps -json ./... > build-inputs/go-deps.json
depreach ci build-inputs --offline --advisories trusted/osv.json -o reports/go-scan
```

Only keep a successful export. The scanner accepts a stream of JSON objects
or an array, up to 16 MiB, 20,000 package records and 100,000 import and
mapping entries. Keep the original file private. It can contain source
paths and build details. Generated reports include external import paths
and module versions.

`go_imports` separates packages from distinct module versions. DepReach
follows the declared imports from the requested application packages,
collapses local prefixes and keeps a separate node for each external
package. Standard library entries are outside this module check.
`go.mod` describes minimum requirements. When both files are in the
scan, the two inventories are reported separately. Use the export alone
to assess a particular build configuration.

When [Go advisory metadata](https://go.dev/doc/security/vuln/database)
includes `affected[].ecosystem_specific.imports`, open the finding in
`index.html` or inspect `go_package_evidence` in JSON and SARIF.

| Status | What the export establishes |
|---|---|
| `imported` | At least one path from an application root ends at a package named for the affected module version. Check `imported_refs` and the corresponding dependency paths. |
| `not_in_export` | With a complete inventory and package list, the imported packages from this module differ from those named for this version. Other builds can select different packages. |
| `unknown` | Missing, conflicting or incomplete evidence prevents a comparison and no positive matching path is available. |

`complete` covers package selection and the scope of the export. An
exact path can be retained when other paths are incomplete. Symbol and
platform fields only indicate that the advisory contains those conditions.
Neither is evaluated. The scan does not infer a function call, production
execution or safety. The finding, policy and open risk stay at module
level. Without import metadata there is no package comparison. A
`go.mod` declaration alone cannot provide this evidence.

For a selected executable, the development CLI supports an additional
[typed Go call review](GO_CALLS.md). Supply `--go-calls` and
`--go-reviewed-targets` together in a read-only scan of a single export.
Only that separate review can report a path from main to an approved Go function.

A dedicated Go review can also take one trusted
[mitigation policy](AUTOFIX.md#when-there-is-no-verified-update).
Keep the policy outside the scanned directory and report directory, separate
from the capture and review, and outside pull request control. Use a regular
UTF-8 JSON file without links (up to 16 MiB). The scanner records its SHA-256
in `summary.json` as `mitigations_sha256` and rechecks the file with the
reviewed build inputs.

With the matching CLI and brief module installed in the same environment,
use absolute paths and a fresh output directory. This example keeps the
scan exit code while producing a brief for blocked or incomplete scans.

```bash
set -eu
report="$WORK/report"
status=0
python -I -B -m depreach ci "$WORK/inventory" --offline --advisories "$WORK/osv.json" \
  --go-calls "$WORK/calls.json" --go-reviewed-targets "$WORK/approved.json" \
  --mitigations "$WORK/mitigations.json" --fail-on critical --require-complete \
  --output "$report" || status=$?
case "$status" in 0|1|3) ;; *) exit "$status" ;; esac
python -I -B -m scripts.sca_brief "$report" || exit 4
exit "$status"
```

A matching, current assessment can report `no_fix_available` alongside
a `reachable` Go witness for the same component in `sca-brief.json`.
Without a fixed version or an assessment, fix availability remains
`unknown`. Check the witness in `findings.json` under `go_call_evidence`
and the proposed measures in the project's `open-risks.json`. A static path
does not establish runtime exposure. The policy leaves the risk open and
preserves the severity gate (exit 1 for a Critical match) and coverage gate
(exit 3 for incomplete analysis with `--require-complete`). This mode cannot
apply changes, run a `--mitigation-rule` or waive a finding.

On a recheck, `watch` reconstructs the paths from the saved SBOM and uses
the current bulletin. Refresh the original export when the build changes.

Errors, replacements, conflicting identities, unconnected packages and
unresolved imports limit coverage. A reported import path cannot establish
which functions ran, which exported symbols were used or whether the
resulting binary was deployed. Review the [Go update plan](AUTOFIX.md#go-module-update-plans)
and repeat the export after testing an update. A separate scan can
[update a single Go requirement](AUTOFIX.md#update-one-go-requirement)
when the module files and local proxy meet the verification requirements.

### Installed Python versions

When a range like `demo>=1` leaves the installed version open, retain a
`pip-inspect.json` from a trusted build as a separate input. Discovery
never starts its interpreter. Alternatively, export a directory of Python
distribution metadata to a fresh CycloneDX file before scanning it.

```bash
depreach inventory --site-packages /trusted/build/site-packages -o evidence/installed.cdx.json
depreach ci evidence --offline --advisories trusted/osv.json -o reports/installed
```

The directory reader uses `*.dist-info/METADATA`, the `REQUESTED` marker
and the presence of `direct_url.json`. It does not import packages.
An editable or URL-based distribution is not assigned a PyPI identity.
The inventory includes all recorded distributions even with `--omit-dev`.
The scanner cannot establish the exact build scope, registry origin or
requested extras. Review those gaps before using the results. A separate
`--pip-inspect FILE` option accepts a saved pip inspect v1 report with any
`.json` filename. Automatic discovery still requires `pip-inspect.json`.

```bash
depreach inventory --pip-inspect /trusted/build/runtime.json -o evidence/runtime.cdx.json
```

The CLI counts all components and separately reports how many have a
package URL (PURL). A local wheel can have a recorded name and version
without a confirmed PyPI identity. Such components remain in the SBOM.
An export with no PURLs returns 3. Exit 0 means at least one component
has a PURL. Check coverage before relying on advisory results.

## Data providers

| Option | Data boundary |
|---|---|
| Default or `--source vdb` | Uses the local AppThreat VDB, refreshing the database as needed. Failed refresh with usable data is a coverage gap |
| `--offline` | No refresh or live package lookups. The local VDB must be usable unless a snapshot is supplied |
| `--advisories FILE` | One [OSV record](https://ossf.github.io/osv-schema/), an array of records or a complete `{"vulns":[...]}` response. A snapshot only covers data supplied by its producer |
| `--source osv` | Sends package ecosystems, names and versions to the [OSV query API](https://google.github.io/osv.dev/post-v1-query/). Multiple pending lookups use [querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) with up to 100 queries per request. Details are checked against the returned IDs and modification times |
| `--cargo-releases FILE` or `--allow-cargo` | JSON array of crates.io sparse index entries or permission to send crate names to `index.crates.io` for lock update proposals. The action input is `allow-cargo` |
| `--go-proxy DIR` and `--go-releases FILE` | Separate, absolute paths to an approved local module proxy and trusted Go download receipts. CLI only. Preview by default, project tests required before writing |
| `--verify-go` | [Run the built-in Go checks](AUTOFIX.md#built-in-go-checks) before and after a proposed update using the local proxy and receipts. Requires the pinned image on a trusted Linux Docker worker. |
| `--releases FILE` or `--allow-pypi` | A local document or array of [PyPI version responses](https://docs.pypi.org/api/json/), or permission to look up package names and versions online |
| `--npm-releases FILE` or `--allow-npm` | A local document or array of [npm version responses](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md), or permission to query the public npm registry |

Use trusted snapshots outside the checkout. Do not select provider files from
an incoming PR. Live OSV and registry calls can disclose private package
names. No project source or model prompt is required. OSV aliases are grouped
per package and installed version. A withdrawn record in a local snapshot
is skipped. A live response that unexpectedly references one blocks
updates. The same scan reuses results across projects and both sides of
a comparison. Partial batch failures keep confirmed matches in the report
and return an error.

During one online OSV batch prefetch, DepReach reuses a single HTTP session
for batch pages and advisory details on `api.osv.dev`. It discards cookies
between requests and closes the session on success or failure. Single-package
queries, registry lookups and subsequent batches use separate sessions.
Offline snapshots open no session. The transport ignores ambient credentials,
does not follow redirects and adds no retries.

Connection reuse can reduce setup time. Each response still has a 16 MiB
limit, with 5-second connect and 15-second read timeouts. The batch checks
its 120-second budget before starting another page or detail request.
Slow responses or large inventories can still exhaust that budget. Skipped
details leave `osv_detail_resource_limit` and CI exits with code 4.

Batch references for the same advisory ID must agree on the UTC modification
time. Trailing fractional zeros do not change the instant. When every
reference for that ID has exactly six fractional digits, a more precise
detail timestamp may match by truncation to microseconds. For example,
`.085813Z` matches `.085813876Z` within the same second. The report keeps
the full detail timestamp in `source_records`. The reverse comparison,
a different microsecond or conflicting references leave an
`osv_modified_mismatch` gap and CI exits with code 4, even with zero findings.

Explicit versions and supported ranges are checked separately. Unsupported ordering,
inconsistent aliases and missing package identities produce gaps. An empty
test dataset cannot establish that dependencies are safe.

For [OSV](https://ossf.github.io/osv-schema/) snapshots the scanner also
supports these **ECOSYSTEM** range comparisons.

- [Maven](https://maven.apache.org/ref/3.9.9/maven-artifact/xref/org/apache/maven/artifact/versioning/ComparableVersion.html)
  accepts up to 16 dot-separated numeric parts of up to nine digits each
  and one supported qualifier. These include `alpha`, `beta`, `milestone`,
  `rc`, `snapshot`, release aliases such as `Final` and `sp`.
  For example, `1.0-RC2` precedes `1.0-RC10`, both precede `1.0` and
  `1.0.SP1` follows it. Explicit affected version lists retain the
  published spelling. Vendor suffixes and complex qualifiers can leave
  the order unresolved.
- [NuGet](https://learn.microsoft.com/en-us/nuget/concepts/package-versioning)
  compares up to four numeric parts followed by optional prerelease
  identifiers. Numeric identifiers compare numerically. Text comparisons
  ignore ASCII case. Valid build metadata is ignored for precedence.
  This also lets `1.2` match an explicitly listed `1.2.0.0`. The parser
  limits release and numeric prerelease parts to nonnegative Int32 values.

The start is inclusive. `fixed` excludes its boundary, `last_affected`
includes it and `limit` alone supplies no fix. An unsupported range
adds `osv_range_unresolved`. Other matches are still kept. A reported
`osv_fix_versions` value is a hint from a bulletin. It carries no evidence
of release availability, compatibility or successful project tests.

## Prioritize findings with KEV and EPSS

These inputs are optional. [CISA KEV](https://github.com/cisagov/kev-data)
records CVEs known to have been exploited. [FIRST EPSS](https://www.first.org/epss/faq)
estimates the probability that a published CVE will see exploitation
activity in the next 30 days. The percentile ranks that score relative to
other scores. Neither signal establishes a call path or exploitation in
your application.

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --kev trusted/known_exploited_vulnerabilities.json \
  --epss trusted/epss_scores.csv.gz --fail-on-kev --output reports/prioritized
```

Keep the approved inputs outside the scanned checkout. The GitHub Action
accepts absolute `kev` and `epss` paths. Use a KEV JSON catalog with a
valid record count and a [daily EPSS CSV](https://www.first.org/epss/data)
with the model version and score date header. A single gzip member with
the `.gz` suffix is also supported. The scanner records dates, SHA-256
hashes and record counts. Invalid files and future dates stop the scan.

For fresh data, `--fetch-kev` or `--fetch-epss` requests the entire
corresponding file from the CISA GitHub mirror or FIRST's daily download
host. These requests send no package or CVE list. The EPSS URL can redirect
once to a dated file on the same host. Its date must agree with the file
header. Download options conflict with `--offline` and a local file for
the same source. Package advisory and release lookups have their own
network settings.

```bash
depreach init . --action-sha "$DEPREACH_ACTION_SHA" --autofix --daily \
  --new-only --fetch-kev --fetch-epss --fail-on-kev --fail-on high
```

The read-only workflow blocks a new KEV match or a new finding at the
severity threshold. This includes additional npm installations. A separate
generated update job keeps the signals but disables those two gates to
attempt repairs. No EPSS threshold is applied. Use `--risk-max-age-days`
to override the 14-day UTC limit. With `--fail-on-kev` a stale KEV file
returns code 3. `--require-complete` also rejects stale data, unmapped
findings or missing EPSS scores when those inputs are enabled.

Open `index.html` and filter by KEV to inspect listed findings. JSON and
SARIF keep the matching CVEs and dates. For an advisory with several CVE
aliases, the report shows the highest available EPSS and that CVE's
percentile. A missing score remains unknown. The report counts findings
without mapped CVEs separately. A CVE absent from one KEV snapshot may
still pose a risk.

Watch accepts the same snapshot options. Supply them again to refresh the
signals. It does not import historical scores or CI policy from old reports.

## Policies and artifacts

Pass `--fail-on` at most once per `depreach ci` invocation. Repeating it
returns exit code 2 before scanning or creating a report, even when both
values match. This applies to both `--fail-on high` and `--fail-on=high`.
If a wrapper sets a default, replace that value before invoking the CLI.
The separate `--fail-on-kev` and `--fail-on-supply-chain` gates can still
accompany one severity threshold when their required inputs are present.

`--fail-on never` is the default observation mode. Choose `any`, `high` or
`critical` to fail on matching findings. Unknown severity counts towards
`any`. `--require-complete` rejects gaps, including the unverified closure
of a flat requirements list. `--base-root PATH --new-only` limits the
severity gate to new matches. Gaps that prevent that comparison fail closed.
An existing finding can also trigger the gate at a new installation or
build location. DepReach compares locations for the same advisory and
exact package version within one manifest.

| Input | What counts as a new location |
|---|---|
| npm lock or shrinkwrap | A different installation path |
| Maven tree | A different dependency chain, artifact type, classifier, scope or optional flag. Changing only an ancestor's version keeps the same location |
| NuGet restore | A new framework or framework and runtime pair. A different route to a package in the same target keeps the same location |

Open **Changes to affected instances** in `index.html` or inspect
`added_instances` and `removed_instances` in `diff.json`. The counts
track locations separately from new advisories. A removal leaves other
copies open. An unverified or ambiguous build path for a shared finding
blocks the comparison with exit code 3 under `--new-only`. The recorded
gap identifies which scan lacked evidence. Keep both exports current.

For partial npm inventories the comparison also tracks each missing
dependency edge. A new gap can hide a vulnerable copy even if the total
number of gaps and their reasons stay the same. In that case the finding
stays in `uncertain` and `--new-only` returns 3. The project summary stores
up to 2,048 distinct SHA-256 digests in `npm_gap_ids`. Older summaries and
overflows require identical input hashes to compare partial inventories.

Open **Comparison needs review** in `index.html` to see which inputs lost
coverage and which advisory needs review. **Baseline** identifies a finding
from the earlier scan. **Current** identifies a finding from the new scan
whose history could not be established. Compare both revisions with the
same advisory snapshot and settings after restoring missing inputs.

| Code | Meaning |
|---|---|
| 0 | Scan finished within policy. Read coverage and finding counts |
| 1 | At least one finding met the configured threshold |
| 2 | Invalid invocation |
| 3 | No checked versions, required coverage unavailable, inconclusive comparison or failed application checks |
| 4 | Input, data, export, update or delivery error |

Open `index.html` locally for a searchable report with paths and next actions.
Read `summary.md` for the job overview, `summary.json` for the project index
and exact gaps, `findings.json` for all matches and `results.sarif` for
annotation. Each project directory contains a CycloneDX `sbom.json`,
`inventory.json`, `findings.json`, `plan.json` and `open-risks.json`. The
optional comparison writes `base/` and `diff.json`. Update evidence is
described in [verified proposals](AUTOFIX.md#verified-proposals).

If the owner confirms there is no upstream fix, a separate local run can
[disable one approved JSON flag](AUTOFIX.md#disable-one-reviewed-feature-flag).
Inspect `mitigation-control.json` alongside the project's `open-risks.json`.
The control can change application behavior. It never suppresses a finding
or overrides an exit policy.

## Review npm lock changes before a CVE

Compare the proposed checkout against a separately checked out, trusted
base revision. Use the same target settings for both. With `--base-root`,
DepReach compares active npm and pnpm v9 lock entries and writes `supply-chain.json`
when a supported lock was read. No archive is downloaded to make this comparison.

```bash
depreach ci proposed --base-root trusted-base --offline \
  --advisories trusted/osv.json --fail-on-supply-chain -o reports/review
```

| Change | What to check |
|---|---|
| `integrity_changed` | The same version now allows a different set of digests under a common strong algorithm. Compare against an independently trusted artifact. |
| `integrity_removed` | A strong digest is no longer confirmed for the same version. Restore a verified integrity declaration. |
| `source_changed` | The registry origin changed for a package at the same location, or a particular version points to a different tarball. Check the mirror and its provenance. |
| `install_script_added` | A new installation declares a script or the flag appeared on an existing installation. Inspect the package's install hooks before permitting execution. |

These are observations about [npm lock metadata](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/).
They cannot prove that the configured registry served those bytes or
that a script ran. They are separate from bulletin matches, SARIF and
the severity threshold. A routine version change can change the tarball
name and digest without raising an integrity event.

The comparison pairs directories, honoring `npm-shrinkwrap.json` over
`package-lock.json` (versions 2 and 3). It compares package names and
installation locations. A moved or additional copy can use the same
version's unambiguous earlier digest or source. An install script on a
new path counts as new even after a move. Different hash algorithms
without a comparable digest leave a gap. The comparison omits credentials,
URL queries and fragments. Redaction, missing strong integrity, local or
bundled sources, unsupported entries, unresolved dependency edges and
limits can make coverage partial. Inspect `projects[].gaps`.

The change gate is off by default. With `--fail-on-supply-chain`, a
change returns 1. Incomplete comparison or a missing supported lock inventory
returns 3 even when events were found. Input and export errors take
precedence. DepReach still reports changes if no advisory matches.
Use [the optional explanation command](AI_REVIEW.md#explain-an-npm-lock-change)
to preview the facts a model would see.

### Shared versions in pnpm workspaces

For `pnpm-lock.yaml` v9, compare each selected package version once. An
importer and two peer contexts sharing a release use the same integrity
declaration. The event's `location` is its package URL. Two different
versions count as a removal and an addition. They cannot establish a
digest change for one release. The comparison makes no claim about
install scripts in pnpm projects.

For the same version, switching between an omitted tarball and an explicit
canonical npm tarball gives `source_changed`. This describes the declaration
in the lock. The actual registry selected by local configuration is unknown.
An external tarball or an unsupported resolution leaves a gap. With an
incomplete inventory, DepReach keeps confirmed pairs and omits counts
of added and removed versions for that pnpm project.

The scanner can match nested `package.json` files to checked importers in
a simple `pnpm-workspace.yaml`. Every selected member must agree with the
lock's dependency declarations, including exact specifier strings. A
missing member lock remains a gap if DepReach cannot establish this
relationship. For a known importer that cannot be confirmed, look for
`pnpm_workspace_unconfirmed` and the project's `unconfirmed_workspace_members`.
The report records hashes of verified files. Use exact member paths or a
single final `*` segment. The checker accepts up to 100 importers, 1,000
discovered candidate paths and 4 MiB of configuration and manifests.
The workspace file is limited to 64 KiB, each manifest to 1 MiB.
This recognition is for scanning. Automated pnpm updates still require
one root importer.

Separate npm and pnpm directories can be compared together. The
`summary.provider` field is `npm`, `pnpm` or `mixed`. Multiple managers
in the same directory, including a switch between base and head, give
`npm_multiple_managers`. Review each lock separately.

For GitHub pull requests, generate a read-only comparison with a pinned
action. Review the YAML before adding `--write`.

```bash
depreach init . --action-sha "$DEPREACH_ACTION_SHA" --fail-on-supply-chain --fail-on high
```

The action input `fail-on-supply-chain: 'true'` requires `base-root`.
The generator keeps this gate in the pull request job. Use `--new-only`
to also restrict the severity policy to new findings. Daily, manual and
draft jobs without a base do not inherit the change gate.

## Verify saved KEV and EPSS evidence

Keep the original KEV catalog and EPSS file together with the original
OSV snapshot in a protected store. Use a separate directory for the
reports. The following example audits yesterday's evidence before asking
what changed today.

```bash
depreach watch retained/scan -o retained/audited --offline \
  --previous-advisories trusted/osv-original.json --advisories trusted/osv-new.json \
  --previous-kev trusted/kev-original.json --previous-epss trusted/epss-original.csv.gz \
  --kev trusted/kev-new.json --epss trusted/epss-new.csv.gz
```

The previous and current flags serve separate purposes. The previous
files must reproduce the historical assessment. Only the current files
can enrich the new findings. Omit `--kev` and `--epss` to leave the
new run without signals. A previous KEV policy never becomes a watch
event gate. Unconfirmed findings cannot carry a previous score into the
current queue.

To compare services that used the same original feeds, place one complete
report directory per service under `runs`.

```bash
depreach fleet runs -o fleet-audited \
  --verify-kev trusted/kev-original.json --verify-epss trusted/epss-original.csv.gz
```

- Verification is optional. When requested, supply the exact set of
  sources enabled in the original run. For a KEV-only scan, pass just
  `--previous-kev` or `--verify-kev`. For a fleet with different
  daily snapshots, verify each cohort separately.
- Use regular local files without links or parent traversal, outside
  the reports and output. Preserve exact bytes, including gzip headers.
  Supply a `.gz` suffix for a compressed EPSS file. The KEV JSON limit
  is 128 MiB. EPSS allows 144 MiB uncompressed or 64 MiB compressed and
  at most two million scores. The original delivery may have used HTTPS.
  Verification reads local files only.
- A digest, source date, version, record count or per-finding mismatch
  stops watch with exit 4 before the next provider is queried. An invalid
  fleet service is unavailable with exit 4. Valid services remain visible.
  An unreadable or changed shared feed blocks the entire fleet review.
  Look for `previous_risk_sha256` in `watch.json` or
  `verified_risk_sha256` on each verified service in `fleet.json`.
- With or without these files, the readers check saved signal metadata,
  aliases, scores, partial coverage and the original KEV decision. They
  preserve the original UTC age calculation. A successful replay of an
  old snapshot says nothing about today's exposure. Without the files,
  consistency alone cannot confirm a missing CVE, the exact source bytes
  or changes to scores hidden behind the recorded maximum.
- Without originals, fleet also checks reports that claim the same
  snapshot digest against each other. When their metadata or recorded
  evidence conflicts, every service using that digest is unavailable
  with `conflicting_risk_evidence`. Supply the original files to identify
  which services reproduce them. Different observation dates, transports
  and age limits are allowed.
- For risk-enabled comparisons retain `base/summary.json` and
  `base/findings.json`. New comparisons bind the base summary with
  `risk_base_sha256`. Older comparisons can lack this digest. DepReach
  checks the saved observations on both sides and rebuilds the comparison
  from them. For `--new-only`, a new installation of an already known
  vulnerable package can trigger the original gate. An unchanged copy
  alone cannot. A saved `diff.json` cannot authorize a different outcome.

Authenticate the artifact store separately. Replacing a complete report
and its hashes is outside the protection of internal consistency checks.
The verification flags above are CLI options. Keep current and archived
inputs distinct in the CI job that supplies them.

## Compare saved reports across services

Use `fleet` in an aggregation job after collecting the latest trusted
`ci` or `watch` artifacts. It needs no checkout, model key or network.
Extract one complete run per directory, for example `runs/api/summary.json`
and `runs/ui/summary.json` with their original supporting files alongside.
Choose a new output directory outside the input tree.

```bash
depreach fleet runs -o fleet-review --expect-service api --expect-service ui \
  --fail-on high --require-complete
```

Repeat `--expect-service` for every job you expect. A missing download then
appears as an unavailable service even when every other job is clean.
The command includes additional folders. Without an expected list it can
only assess the folders supplied. Use short labels of up to 63 ASCII
letters, digits, dots, underscores or hyphens, beginning with a letter
or digit. Reserved device names, trailing dots, case collisions, links,
loose files and invalid service reports cannot produce a clean run.

- `index.html` groups the exact versioned package URL and advisory ID.
  Expand a group to see the service, manifest, installed instance count,
  candidate and mitigation state. An alias alone cannot merge two groups.
  The queue prioritizes groups with current findings, recorded KEV listings,
  highest current severity and number of services. EPSS is the largest
  recorded current score. Service runs may have different dates and feeds.
- `fleet.json` holds all accepted rows. `counts.findings` counts current
  findings per manifest, `counts.groups` includes unconfirmed-only groups,
  and `counts.kev` and `counts.critical` count current groups. The service
  section records the input summary digest, original exit code, reported
  test and draft status and coverage gaps. `summary.md` gives totals only.
- An update made during a run leaves its original inventory in the report.
  A subsequent `watch` retains this warning, even after several rechecks.
  Run `ci` again on the changed checkout. A draft also needs review, merge
  and deployment before a new inventory can represent the deployed service.

The fleet policy is independent of the original exit codes. A damaged or
missing service returns **4** while keeping valid sibling results.
`--require-complete` returns **3** for partial coverage, including applied
changes awaiting rescan or unconfirmed findings. Otherwise `--fail-on`
returns **1** for matching current findings (`any`, `high` or `critical`).
The default `never` is observational. Unknown severity counts for `any`.
The JSON policy flag still records a match when a higher-priority error wins.

Use immutable artifacts from a trusted source. The reader checks internal
hashes of inventories, findings and open risks. Replacing an entire run,
including its summary, is outside that protection. Limit input to 100 services,
5,000 projects, 20,000 current and unconfirmed rows combined, 32 MiB per JSON
file and 256 MiB read in total. The HTML marks any display truncation at
2,000 groups, 5,000 rows or 8 MiB. Keep JSON and HTML private as they include
service names, package identities and manifest paths.
Replayed base projects and observations share these limits. They never
increase the displayed count of current findings.

Try `depreach demo --extended -o .depreach-ci/demo` and open
`.depreach-ci/demo/fleet/index.html` for a disconnected example
covering four services, six projects and a saved inventory recheck.

## Recheck without a checkout

```bash
depreach watch retained/scan -o retained/recheck --offline --advisories trusted/osv-new.json
depreach watch retained/scan -o retained/verified --offline \
  --previous-advisories trusted/osv-original.json --advisories trusted/osv-new.json
depreach watch retained/recheck -o retained/later --offline --advisories trusted/osv-new.json \
  --releases trusted/pypi.json --npm-releases trusted/npm.json
```

Keep the entire previous run together. Watch verifies its SBOM digests,
component references and finding identities, then rechecks the recorded
versions. A hash binds artifacts within a run. Authenticate and protect the
artifact store separately. Watch cannot infer new deployments or local edits.
New runs also bind the findings and open risk files by SHA-256.

For a scan made with `--advisories`, keep an independent protected copy of
that JSON file. The optional CLI flag `--previous-advisories` checks its
original bytes, including whitespace, and replays the old OSV lookups
before opening the new provider. `--advisories` still supplies the **new**
snapshot. The two files may be identical. Replay checks active findings,
component references, negative lookups, gaps, counts and scoped imports
from saved Go builds. It reads no checkout and makes no network requests.
It cannot reproduce a live OSV response or a VDB lookup.

For an [exact local catalog](PURL_ADVISORIES.md), supply the original
catalog with `--previous-advisories` and the current one with
`--offline --purl-advisories`. The replay has a source of `purl` and
no withdrawal count. A missing record leaves the old risk unconfirmed.

On success, `watch.json` includes `previous_advisories` with the original
SHA-256, record and withdrawal counts, checked versions and active findings.
The HTML and Markdown show the replay totals separately from current results.
An unreadable, changed or inconsistent original snapshot produces exit 4,
stage `previous_advisories` and no events. A change to the matching rules
can also prevent replay. Recreate the historical run with the original
toolchain to investigate, then scan again with the current version.
Replay uses the same local JSON limit of 128 MiB and at most 50,000
distinct package URLs. Use a regular local file without links.

With or without replay, DepReach checks the recorded source mode and
metadata. A snapshot must contain enough active records to explain its
observations. For each source ID the highest number of copies in any one
finding contributes to that minimum. One record can affect several projects
or versions. Distinct records in a matched alias group count even when some
did not match the installed version. Previously unconfirmed risks stay
separate. These consistency checks alone cannot prove which snapshot was used.
A local VDB report must retain its refresh outcome and UTC timestamp or
an explicit null. A network OSV result has no snapshot fields.

Before a lookup, watch checks each current finding against the advisory
source in `summary.json`. It checks the severity, the score range of 0 to 10
when a score exists, and the list of references. OSV references use the
scanner's sorted, unique HTTPS format. VDB can preserve decimal strings,
duplicate references and absent metrics. VDB severity `NONE` does not
produce a severity change and appears as `UNKNOWN` in fleet summaries.

The inventory verdict carries `analyzer_version: inventory-only-v1`,
`status: unsupported` and `is_reachable: null`. Any reviewed call paths
remain separate. Older inventory rows with a Python analyzer version
can still be rechecked. Reports that predate both digest fields can
omit severity. An unusable legacy level does not trigger a comparison.
Previously unconfirmed findings can also omit a level.

A malformed current observation stops the run before opening an advisory
provider. Look for exit code 4 and `error.stage` set to `previous_report`
in `watch.json`. Restore the original report or run a fresh scan.
Recomputing a digest cannot fix an invalid finding. These checks cannot
detect every internally consistent replacement of an entire report.

When a run has a [mitigation policy](AUTOFIX.md#when-there-is-no-verified-update),
pass `--mitigations trusted/mitigations.json` on every recheck. Supply
the current approved policy even when it changed. Omission stops the run
before an advisory request. An entry absent from the new policy becomes
`unconfirmed`. Watch never imports an old owner or mitigation text as
authorization. A transition from active to expired produces
`mitigation_expired`. A change in the highest recorded severity of an
advisory group produces `severity_changed` when both observations are usable.
Neither event removes the risk. Repeat checks against the same evidence
do not repeat these events.

Open `index.html` for changes, unconfirmed risks and searchable current
findings. `summary.md` gives the counts for a pipeline log. `results.sarif`
contains the current matches. Read `watch.json` for deduplicated events,
including new advisories, changed
fix hints and previous risks no longer confirmed by a provider. The latter
remain open. Pass release data explicitly to check candidate availability.
The `release_metadata_available` event prompts a fresh checkout scan. It
does not establish that the current project can accept the candidate.
Re-run `ci` on a fresh checkout before changing any files. No scheduled tasks
or outgoing notifications are created by this command.

### Generate a monitor

Use the monitor for a service that can receive new security advisories between
deployments. The following command previews one standalone GitHub workflow.
Add `--write` to create `.github/workflows/depreach-watch.yml` alongside the
other workflows. Keep that file name. If the installed package has no bundled
revision, pass `--action-sha` with the full reviewed DepReach commit.

```bash
depreach init . --watch new_advisory --watch severity_changed --daily --fail-on high
```

The workflow runs on a manual dispatch from the default branch and, with
`--daily`, at 05:37 UTC. It needs `contents: read` and `actions: read` on
GitHub.com. The generator neither activates workflows nor changes repository
settings. Protect the default branch and restrict who can edit workflows.

| Situation | What the job does |
|---|---|
| First run of a revision | Check out the exact SHA and scan the whole project. Apply `--fail-on` to the inventory. |
| Same revision with a trusted report | Download that one artifact and run the [watch Action](#watch-in-github-actions) without checking out the project. Apply the requested event policy. |
| New SHA, confirmed expiration or manual `fresh` | Start a new inventory. This resets event history. |
| Missing or ambiguous artifact for a previous run, invalid identity or unreadable API response | Stop the job. Inspect the failed run and use a manual `fresh` scan to replace the baseline if needed. |

Use `--watch any` alone to stop on any change, or repeat `--watch EVENT`
for distinct [event names](#stop-ci-on-a-change). `--require-complete` applies
to both scan and recheck. The initial severity threshold is independent of
the event policy on subsequent runs. For example, a new low-severity advisory
can trigger `new_advisory` even with `--fail-on high`. Use the other workflow
modes separately for PR comparison, draft changes and AI previews.

Use `depreach init . --source osv --watch go_import_match --daily` to
monitor changes in the affected package list without enabling the other
event types. The initial scan needs a `go-deps.json` export for this signal.

#### Follow up when there is no verified update

Start with an approved [mitigation policy](AUTOFIX.md#when-there-is-no-verified-update).
Store its JSON in a GitHub Actions repository variable named
`DEPREACH_MITIGATIONS`. Use only non-secret information suitable for the
job log and anyone with report access. Keep the UTF-8 JSON within 32 KiB.
The workflow writes the policy to a new private file under `runner.temp`
on each run. Both the first scan and subsequent checks use the current
policy. A missing variable, invalid JSON or a pre-existing file stops the job.

```bash
depreach init . --watch mitigation_expired --watch-mitigations \
  --watch release_metadata_available --watch-registry pypi --watch-registry npm --daily
```

* `--watch mitigation_expired` requires `--watch-mitigations`. The event
  records a transition from active to expired. The owner and review date
  do not suppress a finding.
* `--watch release_metadata_available` requires at least one
  `--watch-registry`. Choose `pypi`, `npm` or `cargo`. Only the recheck can
  send candidate package details to the selected public registries.
  Published metadata is a signal to test an update. The risk remains open.
* `--watch any` only covers configured sources. By default the monitor
  does not send registry requests or read a mitigation policy.

After an event, use the saved report for the next check. Keep using the
current policy even if a measure was removed. Run AutoFix separately against
an up-to-date checkout to verify any candidate.

The selector checks the [current GitHub Actions context](https://docs.github.com/en/actions/reference/workflows-and-actions/variables)
and the [workflow run history](https://docs.github.com/en/rest/actions/workflow-runs#list-workflow-runs-for-a-workflow)
for the same repository, workflow, branch and SHA. It inspects up to 100 runs.
The newest eligible completed manual or scheduled run may have succeeded or
failed. A policy failure can still have a valid report. A previous run with
multiple attempts needs a fresh baseline. The selector checks the
[artifact metadata](https://docs.github.com/en/rest/actions/artifacts#list-workflow-run-artifacts)
for that run, including its origin, digest field and size under 128 MiB.
The [pinned download action](https://github.com/actions/download-artifact/blob/37930b1c2abaa49bbe596cd826c3c89aef350131/action.yml)
receives one numeric artifact ID and run ID. The tool relies on trusted
GitHub storage and a protected workflow. It does not attest the deployment.
If the deployed dependency set changes independently of the commit, use
`fresh` to rescan the project or supply the actual deployed inventory.

### Watch in GitHub Actions

The `watch` Action takes a complete, trusted `ci` or `watch` report. It does
not need the application's source, an installation of its dependencies or a
write token. Run it on a Linux runner. Only use reports from a trusted
build and protect their storage and retention separately.

The example below expects a previous report already extracted into
`runner.temp/previous` by a trusted step. Replace the placeholder with a
reviewed commit SHA. Here a new advisory or overdue mitigation stops the
job. The VDB refresh is the default advisory source.

```yaml
- name: Check the recorded package versions
  id: recheck
  uses: akiracrying/DepReach/watch@REVIEWED_COMMIT_SHA
  with:
    previous: ${{ runner.temp }}/previous
    fail-on-event: new_advisory,mitigation_expired
```

For a report uploaded **in this workflow run**, pass the producing job's
`artifact-name` output to the following job. Put the download immediately
before the recheck. Require a nonempty name so the download cannot expand
to all artifacts. For a report retained outside Actions, restore only the
approved report to the same location.

```yaml
- name: Require a named service report
  env:
    NAME: ${{ needs.inventory.outputs.artifact }}
  run: test -n "$NAME"
- uses: actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131
  with:
    name: ${{ needs.inventory.outputs.artifact }}
    path: ${{ runner.temp }}/previous
```

Supply absolute paths under `runner.temp`. Put additional trusted inputs
outside the report. An `advisories` file selects local OSV data. With no
explicit registry or feed downloads the recheck itself runs offline.
Setting `source: osv` instead sends package names and versions to OSV.
Pass `mitigations` when a policy was used. The optional `kev`, `epss`,
`fetch-kev`, `fetch-epss` and `risk-max-age-days` inputs work like their
CLI counterparts. Enable `allow-pypi`, `allow-npm` or `allow-cargo` to
check candidate release metadata with the corresponding registry.

To record measures on the first scan, the root Action also accepts a
`mitigations` JSON file under `runner.temp`. Use a manual or scheduled
read-only job on the GitHub.com default branch. Keep the file outside
the application checkout, unlinked and within 32 KiB. Supply it separately
from comparisons, registry lookups, reviewed evidence and draft jobs.

`fail-on-event` accepts the [event names below](#stop-ci-on-a-change)
separated by commas, or `any` alone. The empty default records changes.
Set `require-complete: 'true'` to reject gaps and unconfirmed findings.
The Action returns `exit-code` and, for completed checks, `report-path`,
`artifact-name`, `events` and `unconfirmed`. The counts cover all events
and pending findings. Codes 0, 1 and 3 upload the full report before the job
returns its status. Codes 2 and 4 leave the report outputs empty. Only use
the counts after checking the exit code. Use the new artifact as the previous
report for the next recheck to avoid repeating the same alert. Replace it
with a fresh inventory whenever the deployed package versions change.

### Recheck Go module availability

Pass `--go-releases` a trusted
[go mod download -json](https://go.dev/ref/mod#go-mod-download) receipt
from your release process. Use a separate file outside both report
directories. Collect records for exact releases, including candidates.
Watch accepts a JSON array or object stream with unique `Path` and
`Version` pairs plus `Sum` and `GoModSum` in canonical `h1` form.
It ignores cache paths and never opens downloaded artifacts.

```bash
depreach watch reports/go-scan -o reports/go-next --offline \
  --advisories trusted/osv-new.json --go-releases trusted/downloads.json \
  --fail-on-event release_metadata_available
```

When the matching receipt appears, watch checks the candidate version
against the current advisory data. An event means that release metadata
was observed and the lookup returned no matches. It does not confirm
artifact integrity against the public checksum database, a successful
build or the safety of a release. Protect the receipts at collection time.

### Stop CI on a change

For example, stop the job when the registry reports a candidate or a
temporary mitigation needs review. Keep the output directory as a
protected artifact even when the job returns 1.

```bash
depreach watch retained/scan -o retained/next --offline \
  --advisories trusted/osv-new.json --releases trusted/pypi.json \
  --mitigations trusted/mitigations.json \
  --fail-on-event release_metadata_available --fail-on-event mitigation_expired
```

Repeat `--fail-on-event` to select any combination or use `any` for all events.

| Event | Decision for the operator |
|---|---|
| `new_advisory` | Triage a new match on a previously recorded version |
| `advisory_unconfirmed` | Check why the provider lost a previous match |
| `severity_changed` | Reassess priority after an increase or decrease |
| `go_import_match` | Review an imported package newly listed by a known Go advisory |
| `fix_hints_changed` | Compare previous and current suggestions. Check for the first candidate, a changed version or a withdrawal. The risk remains open until verified. |
| `release_metadata_available` | Start a fresh checkout scan and test the proposed version |
| `mitigation_expired` | Have the owner review the overdue measure |

For `go_import_match` the same module version, advisory and build must
move from zero matched imports to at least one, with complete import
evidence on both sides. A newly published advisory has its own event.
Unconfirmed, ambiguous and missing scope data cannot establish the change.
The event records counts only. Consult the report for paths. An import
does not establish that the affected function ran or that platform
conditions apply. The original finding stays open.

`event_policy.matched` in `watch.json` and `summary.json` counts each
selected change once. HTML marks the matching rows. Exit 1 refers to
events in this comparison. Use `retained/next` as the next input, including
after exit 1, so that a continuing condition does not trigger a new event.
Reusing `retained/scan` would compare against the original state again.
Supply the desired switches on every run.

Use `--require-complete` to stop on partial inventory, gaps in requested
risk signals, unconfirmed findings or an inventory that predates an applied
change. Repeated rechecks cannot verify a changed checkout. Run `ci` on
the updated files to replace the inventory. Exit 3 takes precedence over event
matches. Check data availability and retry from the last trusted observation
before accepting an incomplete run as a new baseline. Invalid inputs and
provider or export errors that prevent comparison return 4. An event gate
cannot enforce a standing ban on an existing vulnerability. Use
`depreach ci --fail-on` on the checkout for that policy.
