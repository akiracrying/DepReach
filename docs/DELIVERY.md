# From a backlog ticket to a verified installation

[Quick start](START.md) · [Roadmap](ROADMAP.md) · [Backlog](BACKLOG.md) · [Tests](../.github/workflows/tests.yml) · [Release](../.github/workflows/release.yml)

## Try a build before release

The primary runner is Ubuntu. In the [Tests workflow](../.github/workflows/tests.yml),
`distribution` builds and checks the wheel, a private npm archive and their
checksums. For eligible pushes it records the commit and the digest of
`SHA256SUMS` in the job summary. The `windows_preview` job downloads the
same preview by artifact ID, checks both payloads before installation and
compares Python and npm results. Preview artifacts have a seven-day
retention request. No package registry receives a preview.

The [Linux x86-64 and ARM64 kits](PREVIEW.md#linux-offline-installation)
include all optional parser wheels. Native Ubuntu jobs use the same
verified DepReach wheel. The ARM64 builder rejects the authenticated
x86-64 kit before preparing its own archive. Each clean installation parses
JavaScript, TypeScript, TSX, PHP, Ruby and Rust examples with the installed
kit on a fresh Ubuntu runner. It also checks rejection of
an altered ZIP. Use the [build guide](PREVIEW.md) for installation and the
[offline guide](OFFLINE.md) for platform-specific wheel bundles. Match the
interpreter, architecture and system libraries to the destination. Transfer
checksums independently of the payload. Supply the advisory database,
update caches and test images separately.

## Maven test cache on Ubuntu

The Python 3.11 test job prepares Maven Dependency Plugin 3.9.0 in a
separate temporary repository. The seed project has no application
dependencies. After a successful seed, only a push to the default branch
can save this directory. The save step precedes the synthetic build
checks. Keep credentials, settings, private dependencies and project
artifacts out of the directory.

Branch and pull request jobs use the pinned restore action and the same
plugin, OS and architecture key. An exact hit runs the seed offline.
A partial hit stops the job. A cache miss allows a fresh download with
bounded retries on HTTP 429. Change the key version when changing the
seed inputs or replacing a broken cache. See the [GitHub cache scope
rules](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching).

## Who owns each decision

The parent Codex session reads [AGENTS.md](../AGENTS.md), coordinates the
interfaces, assigns one writer per file and updates the [backlog](BACKLOG.md).
Project profiles live in `.codex/agents/`. The
[sprint skill](../.agents/skills/depreach-sprint/SKILL.md) runs on demand.
A client with [Codex subagents](https://learn.chatgpt.com/docs/agent-configuration/subagents)
and [project skills](https://developers.openai.com/codex/skills/) can load
them directly. If a profile is unavailable, the coordinator can give its
instructions to an ordinary agent. GitHub and registry permissions remain
under their respective owners' control.

For example, after selecting a ready ticket, use a request such as

> $depreach-sprint Take the next ready ticket. Show the acceptance criteria,
> implement it, test a counterexample and prepare a PR summary. Keep changes local.

| Role | Inputs | Deliverable |
|---|---|---|
| Coordinator | User goal, priority and available agents | Plan, file ownership, integrated result and evidence in the queue |
| `dep_graph` | Manifest, environment and advisory snapshots | Components, edges, source identity, conflicts and tests |
| `dep_reach` | Language, entry points, version and target | Supported paths, analysis limits and counterexamples |
| `dep_integrations` | Finding schema and developer workflow | CLI, reports, policy, integrations and compatibility tests |
| `dep_qa` | Original task, integrated diff and reference cases | Independent review and reproducible failures |
| `dep_release` | Revision, version and platform matrix | Checked builds, artifact list and outstanding release gates |

There is no background development schedule. A future weekly report on
blocked tickets and changed metrics could use read-only GitHub access.
Keep long-lived publishing credentials out of development sessions.

## Integrate a change

1. **Check the queue and working tree.** For new work branch from current
   `main` using a short-lived name such as `codex/inv-01-inventory-summary`.
   Sequence dependent PRs or use a temporary integration branch. Use separate
   worktrees for independent builds when needed.
2. **Agree on acceptance cases.** The developer and reviewer each describe
   expected results for a supported input and an ambiguous input. The developer
   implements the change and its tests. The reviewer checks the final diff
   against the original task.
3. **Record evidence.** Use the [PR template](../.github/pull_request_template.md)
   to describe impact, tests, compatibility and risks. When authorized to
   submit a PR, open a draft. Check the exact SHA, comments and final CI
   results. Record skipped cases and untested platforms separately. Recheck
   affected behavior after any branch update.
4. **Review and merge.** Recommended protections for `main` include required
   PRs and checks, blocked force pushes and restricted release tags. Ask the
   owner to review changes to publication, trusted inputs or verdicts.
   GitHub approvals still apply after agent review. Following an authorized
   merge, verify the integrated SHA and CI outcome before marking the ticket
   Done.
5. **Plan recovery.** Include migration and rollback instructions for breaking
   changes before merging. Use a separate revert PR for a regression in `main`.

At the initial audit `origin/develop` was 28 commits behind `main` with no
unique commits. The default process uses ticket branches. If a separate
staging environment is needed, recheck branch history before synchronizing
`develop` and using `codex/* → develop → release PR → main`. A release tag
always identifies the accepted commit on `main`.

## Verification matrix

| Scope | Checks | Pass criteria |
|---|---|---|
| Analysis | Focused tests, Python 3.10–3.12 matrix and offline corpus | Zero incorrect conclusions and decision coverage of at least 0.70 on determinate labels. Explain changed abstentions per case. |
| Inventory and call profiles | [Combined checks](ADAPTER_CHECKS.md#run-the-inventory-checks) on Ubuntu 3.11 | Cover both controls per input, every supported call adapter and the designated native suites. Check missing or skipped native results separately. |
| JS/TS | Node 22 and 24, authored module resolution, scope and value checks | Both versions pass and evidence is retained. Include the Linux symlink case. |
| Composer | Pinned Composer 2.11.4 and a local Linux checker image | Confirm exact lock bytes for direct and transitive patches. Reject mismatched parents, a failed baseline and a failing candidate. Verify ordinary scans work without PHP. |
| Reports | DOM tests with and without D3, manual narrow and wide views | Filters and evidence panels work. Untrusted input displays as text. |
| AI | Mock transports and `--dry-run` | Ordinary tests send no provider requests. Model errors preserve the scanner verdict and exit code. Authorize and budget live checks separately. |
| Distribution | Build a wheel from the sdist, check metadata strictly and install outside the repository without extras | `pip check`, both CLI help commands, `python -m scripts.npm_inventory --help` and model catalog loading succeed. Archives exclude development agent configuration. |
| Release candidate | Repeat the checks, install with `[node,php,ruby,rust]` and rescan fixed inputs using a recorded advisory snapshot | Version, commit, evidence and artifacts refer to the same candidate. |

See the [local checks](../README.md#verification) and
[engineering instructions](../AGENTS.md#checks). Use a new directory for
each corpus run. Distinguish an incorrect result from unavailable data,
network failures and permission failures.

## Publication

**Each merge to `main` starts a release.** Include a fresh
`docs/releases/vX.Y.Z.md` in every PR targeting `main`. In a full checkout
run `python -m scripts.release_check --next-tag` after committing the notes.
The distribution job checks this on PRs. It rejects a reused version on a
different commit and a downgrade. Merge one version at a time. Wait for
registry and GitHub verification before merging the next PR. A superseded
commit fails the current-main check.

On `main` the Release workflow calls Tests once, builds with the selected
version in an isolated checkout, and checks the wheel, sdist and npm archive.
Only after these checks may the tag job create a new remote ref. It never
moves an existing tag. Publication continues in this same run. A manual
`v*` push also enters the workflow. Never push a test tag.

In the official repository the build checks the runner SHA against the
checkout and adds `scripts/action_commit.json`. The identity file in both
archives must match the reviewed commit. Installed builds use it to pin
GitHub Action steps generated by `depreach init`. For ordinary source
installations supply `--action-sha` yourself.

[Release](../.github/workflows/release.yml) runs the full Tests workflow,
checks the release tag against current `main`, verifies committed release
notes and inspects both archives. It seals the notes and archive digests
in a manifest and rechecks the approved inputs before upload.

The default publishing job uses `PYPI_API_TOKEN`. To switch to OIDC, the
owner first configures [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/)
for the exact repository, `release.yml` and `pypi` environment, then sets
the repository variable `DEPREACH_PYPI_TRUSTED_PUBLISHING` to `true`.
Only the OIDC job requests `id-token: write`. The tag and GitHub Release
jobs hold `contents: write`. Neither checks out source. The release job
checks both published SHA-256 values and the npm archive digest before
creating the release. The npm install uses the GitHub asset URL. Registry
publication requires a separate npm publisher.

### REL-01 release checklist

1. **Prepare the candidate.** Include `docs/releases/vX.Y.Z.md` in a reviewed
   PR. Describe CLI, JSON and exit code changes, migration, rollback and
   known limitations. Check version availability. `setuptools-scm` derives
   the package version from the tag. The analyzer version is independent.
2. **Validate before tagging.** Choose an accepted SHA on `main` with a green
   matrix. Check notes, the `vX.Y.Z` format, version and clean installation
   without uploading. Verify that a malformed tag, wrong branch, missing
   notes, failed tests and an existing version all block publication.
3. **Build once after tag authorization.** Recheck the SHA and archive metadata,
   inspect contents and install the wheel in a clean environment. The
   release check compares the source-only Dart and R capture tools in
   the source archive with the verified commit and excludes them from
   the wheel. Record
   hashes, an SBOM and build provenance. Pass the same files to every
   subsequent job.
4. **Limit publication permissions.** Keep build jobs read-only. Pin external
   actions to [reviewed commit SHAs](https://docs.github.com/en/actions/reference/security/secure-use).
   Verify any new publishing identity on a test channel before retiring the
   previous credential.
5. **Verify each channel.** Match registry hashes to the approved artifacts
   and install the exact version outside the checkout. Use those files and
   notes for the GitHub Release with a link to PyPI. Record each online check.
6. **Recover from partial failure.** Rerun failed jobs in the original run.
   A fresh build deliberately refuses to upload an existing PyPI version.
   If PyPI already accepted the files,
   verify their hashes and complete only the outstanding step. Stop on any
   discrepancy. Prepare a new version for defective artifacts. Yanking a
   release, changing registry settings and publishing each require authority.

## Distribution channels

| Channel | Developer experience | Remaining checks |
|---|---|---|
| Historical PyPI baseline | `pip install depreach==0.2.0` or `pip install "depreach[node]==0.2.0"` in an isolated environment | Check the [registry](https://pypi.org/pypi/depreach/json) separately from Git. Newer features require a matching build. |
| Next PyPI release | Installation through pipx, execution via uvx and an optional JS/TS parser extra | Test clean Linux, macOS and Windows systems outside the repository. Check native dependencies and distinguish missing advisory data from installation failure. |
| OCI and GitHub Actions | Target a GHCR image pinned by digest for a read-only PR check | Check non-root execution, a read-only checkout, separate database and report volumes, and offline behavior. |
| npm | The [private prototype](NPM_CLI.md) bundles the wheel. Use `DEPREACH_PYTHON` with a matching installed wheel on CPython 3.10–3.12 or use uv with Python 3.11. | Before public distribution, verify name ownership, permissions, licensing, size, signatures, exit codes and JSON parity. Avoid implicit pip installation, postinstall scripts and arbitrary binary downloads. Configure [npm Trusted Publishing](https://docs.npmjs.com/trusted-publishers/) independently. |
| Later channels | GitHub Releases archives, Homebrew and WinGet as demand warrants | Require a supported binary, verified clean installs and a documented update procedure. |

The [npm release archive](NPM_CLI.md#install-from-a-github-release) stays
private in npm metadata to prevent accidental registry publication. A
matching `DEPREACH_PYTHON` environment runs it without uv.
