# AutoFix preview

Use the development checkout with `pip install -e ".[dev,node]"`. The first
iteration reads a saved DepReach findings array and produces a **review plan**.
It does not contact a registry, run project commands, edit packages, open PRs
or mark findings resolved. AI credentials are unnecessary.

## Try it locally

```bash
depreach fix --dry-run --input reports/my-app/report.json --requirements ./my-app/requirements.txt
depreach fix --dry-run --input reports/npm-scan/vulnerabilities.json --output plan.json
```

With no output path the plan goes to stdout. Provide a new filename in an
existing directory to save it. The CLI refuses to overwrite an existing
file. Exit 0 means the plan was generated, including an empty plan or one
with unresolved actions. Invalid arguments and rejected input exit 2.
Keep the scanner's own exit code for CI policy.

For a reproducible offline example, save this **synthetic** input as
`sample.json` and put `demo==1.2.0` on line 1 of `sample.txt`.

```json
[
  {"purl":"pkg:pypi/demo@1.2.0","installed_version":"1.2.0","cve":"TEST-1","vdb_fix_versions":["1.3.0"]},
  {"purl":"pkg:pypi/other@2.0.0","installed_version":"2.0.0","cve":"TEST-2","affected_version":"<3"}
]
```

```bash
depreach fix --dry-run -i sample.json --requirements sample.txt
```

The first action previews `demo==1.3.0` on line 1. The second keeps the risk
open with `no_version_evidence`. The string `<3` alone cannot establish
a fixed release. Every action retains `verification: "not_run"`.

## Interpreting a plan

The CLI fingerprints the exact report bytes and optional requirements
file. Actions are grouped by versioned PURL. The scope is limited to the
supplied findings. Ignored results and dependencies missing from the
original inventory cannot be recovered from this file.

| Status | Meaning |
|---|---|
| `review_candidate` | All supplied advisories for this PURL point to one newer version worth checking |
| `no_version_evidence` | At least one advisory has no usable hint. Check vendor guidance and monitor the release. Older reports often have no hints |
| `conflicting_versions` | Hints disagree. Review release branches and constraints |
| `candidate_has_findings` | The report already names the target as affected. Review those findings first |

New scans retain usable `fix_version` hints from matching VDB package
prefixes in `vdb_fix_versions`. A provider can derive a hint from a range.
The preview accepts plain numeric releases, requiring three components for
npm. It excludes placeholders, prereleases and downgrades. Support for
qualifiers and custom registries is limited. A candidate may be unpublished,
withdrawn, incompatible or affected by a different advisory.

For simple Python requirements, `pin_preview` shows a normalized declaration
and line number. It requires the same package and exact version spelling in
a file of unique, plain `name==version` declarations. Extras, constraints,
hashes, markers, line continuations and includes disable line previews.
No referenced files are opened. A pin in this file can itself be transitive.

For npm, inspect `instances` for the root declaration and dependency group
of each locked copy. The candidate version belongs to the affected leaf.
Do not use it as the version of the parent. Check other parents, re-resolve
the lockfile and verify every copy. A missing root path remains unknown.
See [npm installation evidence](NPM.md).

## Scan coverage in pipelines

Successful Python and npm `--scan` exports include a version 1
`scan-summary.json`, with SHA256 digests of the SBOM and report. Capture the
path printed by that successful run. If a filename is reserved, a numbered
alternative is used. Use a fresh workspace for concurrent scans of projects
with the same name. Individual files are written atomically. A directory
is not a transaction. Ignore old artifacts after a failed run.

Read the inventory provider, instance and unique version counts, coverage
limitations, totals before/after filtering, VDB update status and snapshot
time alongside the findings. A skipped or failed refresh leaves the
database age dependent on the local copy. Missing or empty databases
remain scan errors. Pinned requirements have partial coverage. A complete
npm lockfile graph alone cannot establish the installed tree or validate
all version ranges.

To re-render the saved coverage card, pass the original matching files.
The command rejects mismatched hashes.

```bash
python -m scripts.html_report --input reports/my-app/report.json --sbom reports/my-app/my-app_sbom.json --summary reports/my-app/scan-summary.json --output refreshed.html
```

The [roadmap](ROADMAP.ru.md) covers release verification, isolated updates,
before/after tests, rescan, PR automation and monitoring for fixes.


## Verified proposals

The [CI command](CI.md) builds its own plan from the current inventory.
It never applies a saved preview or arbitrary patch. During a normal scan,
changes are opt-in. The following illustrates a trusted checkout with
local advisory and registry data held outside the project.

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --releases trusted/pypi.json --npm-releases trusted/npm.json \
  --output reports/proposal
```

Inspect `project-*/proposal.json` and `proposed-sbom.json`. Look for
`apply_eligible` and the independent `rescan` of the edited bytes.
`plan.json` preserves the initial, unverified hints. The Python preview
diff omits comments and context to avoid disclosing incidental secrets.
It is intended for review. The scanner computes the edited bytes separately.

| Update | Requirements for a staged change |
|---|---|
| Python | A file of simple numeric, exact pins. Every reported advisory for a changed pin provides a usable version hint. A compatible non-yanked wheel exists. The new version has no matches in the same source. The pinned dependencies satisfy the known direct and reverse constraints. Missing release metadata or dependencies block writing |
| npm | A v3 npm lock with every installation available. Public registry metadata and canonical SHA-512 integrity are required. Incoming ranges and peers must accept the new versions. Every affected copy is updated together. The reconstructed graph must preserve locations and edges |

### When the first version does not fit

The scanner first tries the advisory target. Local release snapshots can
also support a bounded search of up to 64 combinations per project.

- For Python, an advisory that suggests `1.3` and another that suggests
  `1.4` can lead to `1.4`. The snapshot must contain metadata at the
  highest applicable boundary. If that release is yanked, lacks a compatible
  wheel or conflicts with another pin, the search considers higher releases
  in the same major line, or the same minor line below 1.0. It rejects
  ambiguous minima. `selection: minimum_compatible_snapshot` describes
  the supplied releases only. Each change is checked against the advisory
  source again.
- For a single affected npm leaf version, an ordinary dependency constraint
  at an immediate parent can prevent an update. Supply metadata for the
  installed and candidate parent versions and the target leaf. A
  `parent_upgrade` proposal must preserve dependency names, validate all
  incoming constraints and keep `package.json` unchanged. Incompatible
  peer, optional or root ranges still block the update.

The initial hint stays in `plan.json`. Read `proposal.json` for the selected
versions, failed attempts, verification scope and reasons for stopping.
The live registry options query exact versions only.

Neither path downloads or builds target packages for metadata checks.
A registry digest is a claim about a file until the installer verifies its
bytes. Verify against the same target platform as deployment. Complex pins,
project-wide overrides, missing lock edges, version conflicts and changes
to the graph can all leave an open risk. These limits prevent a partial
rewrite of unsupported dependency graphs.

To permit public metadata lookups, replace the registry snapshot options
with `--allow-pypi` or `--allow-npm` and remove `--offline`. These
options transmit package names and versions. Neither option sends source.
Use `--apply` only on a trusted, disposable checkout. A policy failure or
detected change to the checked inputs prevents writing. The scanner checks
each original file before replacing it and attempts rollback on a later
failure. Concurrent editing and interrupted writes can still invalidate
a multi-file change. Keep a clean copy. The top-level findings always
describe the original checkout.

## Test the project before writing

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --releases trusted/pypi.json --verify-image "$CHECK_IMAGE" \
  --verify-timeout 300 --apply --output reports/verified
```

Supply a trusted, already present Linux image identified by
`registry/name@sha256:<64 hex digits>` or its full `sha256:<64 hex digits>`
local ID. Prepare it with an offline toolchain, an offline dependency
cache for both versions, `/bin/sh`, `cp` and an executable
`/usr/local/bin/depreach-check`. The checker receives a writable project
copy as its working directory. It must install or resolve the exact
dependencies from that copy and run the project's build and regression
tests. Return a nonzero status on any failure, including skipped required
checks. An exit code alone is only as meaningful as the trusted checker.

The runner uses [Docker run](https://docs.docker.com/reference/cli/docker/container/run/)
with no network, no image pulls, a read-only root filesystem, a read-only
input mount, an unprivileged user and separate temporary filesystems for
each run. Output is suppressed. `verification.json` records both snapshot
hashes, the image, command and outcomes. The scanner recomputes both
snapshots from the checkout and proposed bytes after testing. Each side
must carry a passing check and a zero exit code. A broken baseline, timeout or test
regression blocks writing. With no `--verify-image`, `--apply` performs
metadata checks and rescan only. With no eligible change, no tests run.

Use a dedicated worker and a clean, secret-free checkout. The snapshot
excludes hidden files, common credential names and build outputs. This
can omit project configuration needed by tests. It cannot recognize secrets
embedded in arbitrary source files. A Docker container shares the host
kernel. Never use a privileged runner or hand a Docker socket to project code.

## Delivery to a draft pull request

Enable only in a dedicated, trusted job. The following template belongs in
the consuming repository after the action revision is available. Replace
`REVIEWED_COMMIT_SHA` with a reviewed full SHA. Configure a trusted
`DEPREACH_CHECK_IMAGE` repository variable containing a registry reference
pinned by digest. Public registry metadata lookup is enabled explicitly.

```yaml
name: Verified dependency fixes
on:
  workflow_dispatch:
  schedule:
    - cron: '17 5 * * 1-5'
permissions:
  contents: write
  pull-requests: write
concurrency:
  group: depreach-verified-updates
  cancel-in-progress: false
jobs:
  propose:
    if: github.ref_name == github.event.repository.default_branch
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
      - name: Fetch the approved checker by digest
        env:
          CHECK_IMAGE: ${{ vars.DEPREACH_CHECK_IMAGE }}
        run: |
          [[ "$CHECK_IMAGE" =~ ^[a-z0-9._/-]+@sha256:[a-f0-9]{64}$ ]]
          docker pull "$CHECK_IMAGE"
      - uses: akiracrying/DepReach@REVIEWED_COMMIT_SHA
        with:
          allow-pypi: 'true'
          allow-npm: 'true'
          verify-image: ${{ vars.DEPREACH_CHECK_IMAGE }}
          github-draft: 'true'
          github-token: ${{ github.token }}
```

The underlying CLI uses `--github-draft` instead of `--apply`. It checks
the Actions event, default branch, SHA, coverage, registry evidence and
per-file contents. Before writing, it checks the paths, executable bits and
Git blob identities of every included file against the remote base tree
and its proposed changes. Hidden files and other checker exclusions remain
outside that proof. A late ref change can leave a branch or draft behind
even when the job reports a conflict. Inspect that state before retrying.
The [GitHub Git Data API](https://docs.github.com/en/rest/git/trees)
creates a commit for the allowed files. Further changes use
[fast-forward updates](https://docs.github.com/en/rest/git/refs) only.
A matching open draft on `depreach/verified-updates` is reused. A human
handoff, moved base, manually closed PR or unrecognized branch stops the
operation. After merging, remove that automation branch before the next
batch. GitHub operations span several requests. A failure may leave a
branch or an outdated PR description requiring inspection. No force push,
merge, tag or publication is part of the bot.

Use a fresh worker with no unreviewed steps between checkout and scan.
The Git Data check verifies the files being changed. It cannot authenticate
the entire local test tree. The action installs Python dependencies within
the version ranges declared in this checkout. Review those dependencies
and your package source before enabling a write token.

The repository must permit Actions to create pull requests. Follow
[GitHub's workflow trigger rules](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)
when planning review checks. Check branch protection and required approvals
independently. The template is documentation and creates no active schedule.

## When there is no verified update

`open-risks.json` keeps the original risk open, distinguishes missing
evidence from a documented lack of a fix and records what to recheck.
Pass `--mitigations trusted/mitigations.json` to attach reviewed operational
guidance. The entry below is fictional.

```json
{
  "schema_version": 1,
  "mitigations": [{
    "purl": "pkg:pypi/demo@1.2.0",
    "advisory": "TEST-1",
    "owner": "payments-platform",
    "upstream": "no_fix_available",
    "review_by": "2027-01-15",
    "reference": "https://example.org/advisories/TEST-1",
    "measures": ["Keep the optional import endpoint disabled until the vendor update is verified."]
  }]
}
```

The review date is inclusive in UTC. An expired or ambiguous entry does
not suppress a finding. Measures are displayed as data. No commands or
remote links are executed. Use `depreach watch` with a refreshed data
source to detect changed fix hints and candidate metadata.
