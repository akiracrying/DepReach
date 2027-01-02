# Diagnose missing npm package calls

Use an approved local checkout and a fresh, complete CI artifact directory.
Keep the original scanner exit code. This separate read-only diagnostic
cannot authorize a release, a fix or a reachability verdict.

## Reproduce the observation

Run from the source checkout with the development dependencies and Node
parser extra installed. The [offline cases](../tests/test_auto_node_diagnostics.py)
author their own lock, advisories and application bytes. They never run
application code or download packages.

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_auto_node_diagnostics.py
```

A large file sorts first by name and contributes 257 calls through a local
alias. The old 256-call limit filled before filtering that alias. No hints
survived. Giving smaller files first opportunity preserves the independent
demo call within the same budget. The six-case comparison measures this
change in the automatic brief, counting each case once across advisory rows.

| Order | Cases | Correct matches | Wrong | Abstained | Unsupported | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Name | 6 | 2 | 0 | 3 | 1 | 0 |
| Size then name | 6 | 3 | 0 | 2 | 1 | 0 |

## Inspect one project

Use the report layout described in [npm finding review](NPM_FINDING_REVIEW.md).
Set SUMMARY_SHA from an independent trusted record of summary.json. Select
the project number from project-0001 and pass the directory containing its
package.json and lock as checkout. Keep reports outside that directory.
Create the source digest on the approved checkout and preserve it as
SOURCE_SHA for the second command. A digest generated from an untrusted
copy cannot establish approval.

```sh
python -m scripts.npm_call_diagnostics report --summary-sha256 "$SUMMARY_SHA" --root checkout --project 1 --snapshot
python -m scripts.npm_call_diagnostics report --summary-sha256 "$SUMMARY_SHA" --root checkout --project 1 --source-sha256 "$SOURCE_SHA" --json
```

Drop --json for counts and short next steps. File IDs hash relative POSIX
paths with SHA-256. Installation IDs hash the full component reference.
Each list previews eight IDs and reports omitted counts. Source snippets,
filenames and local configuration values are excluded. The source digest
covers selected bytes, configuration, file names and sizes and capture gaps.
It does not cover the contents of omitted files.

The 160-file control captures and parses 128 files, skips 32 including
the large bundle, and reports one unresolved import, one direct installation,
one parent-only observation and zero reviewed targets. The result is partial.
Skipped counts refer to source budget exclusions. Nested projects are pruned
as a unit and recorded separately without inspecting their contents.

Explicit .cjs and .mjs bindings are supported. For .js files, CommonJS
credit accepts an explicit "type": "commonjs" or an unambiguous CommonJS
binding in an untyped owning package. An import
can be verified lexically without a call. Counts for direct and parent-only
hints are distinct installations per file, summed across files. The latter
identify downstream findings whose top-level parent is called. They do not
prove a call to a downstream function. Reviewed targets require separate
[saved call evidence](NPM.md) and matching application source hashes.
No runtime conditions are established.

For this diagnostic, custom JS or TS resolution blocks the affected
directory subtree. Review configuration and nested locks separately.
Default capture limits include 128 files including configs, 256 KiB per file,
2 MiB total and 6,000 directory entries. Input changes, unavailable
evidence or oversized output return 4. Argument errors return 2. A
successful observation or snapshot returns 0 even with coverage gaps.

## Larger services and selected installations

The default diagnostic keeps the 128-file limit. Use --profile expanded for a standalone 512-file diagnostic. For builds
with automatic expanded capture, set the environment before starting the
scan and each reader. Use the same profile for both steps.
Use an approved source snapshot digest, never an arbitrary value supplied
by the project being scanned. Select a path from the same project's finding.

```sh
export DEPREACH_CALLS_PROFILE=expanded
python -m scripts.npm_call_diagnostics report --root checkout --project 1 --summary-sha256 "$SUMMARY_SHA" --profile expanded --snapshot
python -m scripts.npm_call_diagnostics report --root checkout --project 1 --summary-sha256 "$SUMMARY_SHA" --profile expanded --source-sha256 "$SOURCE_SHA" --installation node_modules/demo --json
```

Check capture_provider in the result. A diagnostic capture does not
demonstrate that the job used automatic capture. A complete automatic
snapshot may be reused when the captured names, bytes and configuration
produce the same digest. Expanded capture retains byte and syntax limits.
A failed automatic capture cannot produce a verified table.

Replace --json with --operator-summary for aggregate JSON without file
rows. Compare summary_sha256 and source_sha256 with independently approved
values. Verify diagnostics_sha256 against the sorted ASCII --json payload
excluding the terminal line ending. This binds the summary to a specific
observation. It does not authenticate the producer. A changed source
returns exit 4 without progress. A snapshot alone cannot supply counts.

The project ID binds the report digest, project number, manifest and input
digest. The installation ID hashes the selected component reference. Keep
both IDs together. Import and parsing totals cover the project. Direct,
parent-only and reviewed target counts are restricted to the selection.
The files preview contains up to 128 rows, prioritizing selected evidence.
Check files_unlisted and omitted_unlisted separately. Text output includes
one file ID prefix per first_loss group and up to three ranked next steps.
A target_mapping gap indicates missing reviewed evidence. A subpath binding
identifies a package installation without proving its export is loadable.

The [profile test](../tests/test_npm_call_diagnostics.py) uses 155 CommonJS
workers with named imports, a direct entry, a parent call, a dynamic import
expression, an unsupported TypeScript file and a large generated module.
It runs both standalone profiles on the same checkout with no profile
overrides in the reader. These results are independent of the earlier
comment-file control.

| Profile | Discovered | Captured and examined | Parsed | Skipped | Unsupported format | Direct | Parent only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| default | 160 | 128 | 128 | 32 | 1 | 125 | 1 |
| expanded | 160 | 160 | 159 | 0 | 1 | 156 | 1 |

Parsed and unsupported format can overlap. The large module exceeds the
syntax budget only after expanded capture includes it. Both observations
are partial, with one unresolved import and zero reviewed targets. Counts
are per file and installation, not distinct vulnerabilities. In the six
CommonJS controls there are two supported calls, three abstentions, one
unsupported format, zero wrong matches and zero skips. Recheck the integrated
profile in the actual delivery environment before relying on these results.


## Single-job acceptance checklist

Hosted verification is pending. The GitLab generator currently clears
the environment with `env -i` and passes the calls root and revision.
Setting a job variable alone cannot select expanded capture there.
The standalone CLI renders a combined report. The generated job still
needs to invoke it and select the final artifact without changing the
original exit code. Keep the default unchanged until that integration
is reviewed.

1. Record the immutable tool revision, version, image digest, Node parser
   availability, overlays, project revision, trigger, baseline and job links
   in the private run log. Use a separately authorized trial only.
2. Confirm one visible `depreach-sca` job. Compare the default and expanded
   runs on the same revision. Allow only the trusted expanded setting
   through the clean environment for capture and all readers. Check
   capture_provider is automatic for that run. Never execute target code.
3. Match the project and installation, summary, source and diagnostic
   digests before showing the operator summary. Open index.html and compare
   counts, severity, paths, gaps and next actions with JSON and job output.
   Require explicit denominators and separate parent hints from reviewed
   calls. Check changed inputs suppress stale counts and preserve the
   original policy verdict. Inspect artifacts for source or secret leakage.
4. Compare protected scheduled execution with a read-only merge request.
   Verify unchanged permissions and release gates. Record absent scenarios
   as unverified. Correct discrepancies and repeat on the same project.
   Repeat with the released image without overlays before claiming delivery.


## Integration and release gates

Build a reviewed change on a freshly verified main revision. Limit the
first review to the pinned npm finding reader, Node call ordering and
binding checks, the diagnostic and wrapper modules, their four test files
and the two npm review guides. Review the ordering change separately
because it affects which calls survive the shared budget. Exclude unrelated
framework changes. Recheck the reader against current scan artifacts.

The smallest independent report change is the standalone findings
overview with its DOM checks. It consumes existing scan artifacts and
does not require expanded capture. A combined usage report also depends
on the npm reader, diagnostics and their verified source inputs.
For job integration, review the automatic capture profile and its tests
before wiring the clean environment, diagnostics and HTML together.
Keep the optional Node parser in the tested image. Verify the default
and expanded runs, missing parser, duplicate advisories, changed source
and unsupported scope on Ubuntu. Run the full suite, offline corpus,
Node oracle, report DOM and distribution checks on the assembled revision.
Repeat compatibility checks on Windows. Inspect installed wheel and image
behavior from outside the checkout.

Require an independent diff review and the hosted comparison above.
Record the candidate SHA, checks, remaining gaps and release decision
before merging. Verify the release version, tag, package and image digests
and installed commands against the merged revision. Keep shipment pending
until the published image passes the same comparison.


## Build a combined offline report

Start with an approved checkout, an offline advisory file and a new report
directory. This demonstration uses a synthetic direct dependency called
demo. Keep your normal failure policy in CI and propagate the original scan
exit code even if diagnostics are unavailable.

```sh
export DEPREACH_CALLS_PROFILE=expanded
python -B -m scripts.ci checkout --offline --advisories advisories.json --fail-on never -o report
SUMMARY_SHA=$(sha256sum report/summary.json | cut -d' ' -f1)
SOURCE_SHA=$(python -B -m scripts.npm_call_diagnostics report --root checkout --profile expanded --summary-sha256 "$SUMMARY_SHA" --snapshot)
python -B -m scripts.npm_call_diagnostics report --root checkout --profile expanded --summary-sha256 "$SUMMARY_SHA" --source-sha256 "$SOURCE_SHA" --installation node_modules/demo --html-dir review --operator-summary
```

Open review/index.html. The command creates a fresh directory outside
both input trees and refuses existing directories. For a single new file,
use --html review.html instead. Keep report/index.html for the original scan.
For a local wrapper add --entry with the relative entry filename. To confirm
an unchanged affected installation, supply --after with another report
directory, --after-sha256 with its approved summary digest and --advisory
with the exact original finding ID. The count covers the matching version
only. A changed or missing slot cannot establish a fix. No application
tests, approvals or deployment are implied.


## Read-only trial and rollback

Use the same immutable application revision, admission policy, advisory
snapshot and runner for both sides. Record the last approved image by
digest and retain its original index.html and exit status as the baseline.
Build the candidate from a reviewed revision with the Node extra. Keep the
candidate image digest and all report hashes in the protected run record.
Do not pass provider credentials or grant write access to the project.

Check the selected slot against findings.json and open-risks.json. Compare
file coverage, direct observations, parent hints and reviewed targets
separately. Exercise the usage filter and inspect a nested copy with no
direct evidence. A mismatched digest must leave the baseline intact.
If these checks fail, discard the candidate presentation, restore the
approved image reference and remove the expanded setting. Retain the
scan result and record which comparisons could not be made.


## CI handoff for a single artifact

Run the diagnostic from the trusted installation, with the scanned
repository outside the tool import path. Use a new --html-dir for every
attempt. Publish its index.html only on success. On a diagnostic error,
keep the ordinary scan page and surface the diagnostic failure separately.
Do not place an access token or provider key in the rendering process.
Preserve the scanner exit status for the release gate.

To show a revision, pass --revision with the trusted 40-character lowercase
commit ID and --brief-sha256 with the independent SHA-256 of sca-brief.json.
The saved brief must attest to the same summary, project, inventory and
complete source snapshot. Missing revision evidence is displayed as
unavailable when both options are omitted. An inconsistent supplied pair
prevents output. The evidence drawer also identifies the capture profile.
Use Next matching finding to move among visible rows for the selected copy.
Clear filters if the selected rows are hidden.

Before release, run the [delivery checks](DELIVERY.md) on the integrated
revision. Verify that the installed CLI exposes --html-dir and both brief
options. An older image, a source checkout and an installed package can
have different capabilities. Record their identities separately.
