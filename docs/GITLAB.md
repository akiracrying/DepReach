# GitLab SCA on Ubuntu

Run one read-only `depreach-sca` job. It checks the full checkout against
advisories, enforces a severity policy and writes a local agent brief.
No DepReach account, model key or hosted service is required. GitLab has
no generated update job, project test execution, repair branch or draft
merge request. An operator must verify any proposed response separately.

## Preview your first GitLab job

Use the public Docker Hub image for **Linux amd64** with a trusted
DepReach CLI **0.3.26** installation. No local image build or registry
login is required. From the application root, preview the job in Bash.

```bash
DEPREACH_IMAGE='docker.io/akiracry/depreach@sha256:285dc0c032c36ce9b83ab506ce928d623c4f9162024e86e48afbf194d91000b4'
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE"
```

This prints YAML without writing files or pulling the image. Check that
`depreach-sca.image.name` matches the full reference above. Review the
script, rules and artifact paths before adding `--write`. Keep the same
shell for the commands below.

The digest pins the verified 0.3.26 image. Features added after that
release require a matching reviewed CLI and image.

## Prepare a trusted runner

Use a trusted Ubuntu amd64 runner with the Docker executor and a fresh,
isolated checkout. Allow the runner to pull the pinned image. Run setup
from a trusted environment without project-controlled Python paths.

The generated job uses a fresh clone, disables inherited defaults and YAML
variables, and takes no artifacts from earlier jobs. The public image runs as
non-root UID 10001. Give that user permission to create `.depreach-ci/`
in the checkout. The job
runs the installed CLI from a temporary directory with an empty environment
apart from fixed paths, cache settings and locale. Keep secrets out of the
job and review the merged pipeline configuration before enabling it.
Do not let an untrusted change replace the gate or its image.

Generation is offline. During CI the default VDB source can download an
advisory database. Choosing `--source osv` sends package details to OSV.
Review [provider access](CI.md#data-providers) before scanning private
dependencies. Neither mode installs the project's packages.

### Use the published image reference

Use the [public pin above](#preview-your-first-gitlab-job) or follow
[the operator build walkthrough](CONTAINER.md#from-a-verified-wheel-image-to-gitlab)
for your own registry. For an operator build, verify the upload receipt,
exact registry manifest and smoke test after a clean pull.

Keep the resulting `DEPREACH_IMAGE` unchanged for the commands below.
It must include the approved registry, repository and Linux amd64
single-platform manifest digest. For a multi-platform release, obtain
approval for that child manifest. An index or manifest list cannot pass
this verification path. The offline kit digest and Docker configuration
ID identify different objects.

Pass `--image` exactly once. Expand variables in your trusted setup shell.
Use a literal reference without credentials, tags, query strings or
fragments. Configure private registry access separately on the runner.
The CLI rejects unresolved templates and digests made of one repeated
hex digit. It checks syntax offline and cannot confirm publication or
approval. Compare the preview's `image.name` with the full approved
reference before writing.

## Start a new pipeline

After reviewing the preview, create the file in the application root.

```bash
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" --write
```

With no existing `.gitlab-ci.yml`, this writes the complete pipeline with
one job in the regular `test` stage. Commit the reviewed file through your
normal process. The job runs for merge request pipelines, web pipelines
and the default branch. The rules do not automatically cover tag pushes
or every feature branch push.

The default is `--fail-on critical`. To observe findings without blocking
on severity, add `--fail-on never` to both commands. Use `--require-complete`
to stop on inventory gaps as well. Choose these options before writing.

### Verify a change with the same standalone job

For a new pipeline use the [pinned preview](#preview-your-first-gitlab-job)
and the write command above. Leave optional advice disabled. The job needs
no model key. It still needs the configured advisory source.

1. Download the `depreach-sca` artifacts for the commit under review.
   Open `index.html` locally and confirm the policy, coverage and scan
   `exit_code` in `summary.json`. A policy block (1) stands even if
   advice is missing. Investigate incomplete scans (3) and missing
   artifacts before drawing conclusions. See [Read the result](#read-the-result).
2. Use `sca-brief.md` and `findings.json` to identify the advisory,
   manifest and affected copies. If no fix exists, keep the risk open.
   Record a temporary measure, owner and review date separately.
3. After updating the dependency and lockfile, run project tests and
   rerun the same job on the candidate. Compare coverage and each
   installation with the original report. A passing threshold alone
   cannot establish removal. Keep the protection if any affected copy
   remains or coverage is uncertain. Review removal separately.

## Add to an existing pipeline

Use the same commands when `.gitlab-ci.yml` already exists. The generator
creates only `depreach.gitlab-ci.yml`. Merge the following entry into the
existing include list and keep at least one regular job. Here is a minimal
parent pipeline with a default-branch release gate.

```yaml
include:
  - local: '/depreach.gitlab-ci.yml'

verify:
  stage: test
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_PIPELINE_SOURCE == "web"'
  needs:
    - job: depreach-sca
      artifacts: false
  script:
    - echo "Scan gate passed"

release:
  stage: deploy
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  needs:
    - job: depreach-sca
      artifacts: false
  script:
    - echo "Release gate passed"
```

The scan runs in `.pre`. GitLab needs a regular stage job in the selected
pipeline too. Here `verify` provides one for merge requests and web runs
without deploying. If your pipeline already selects a regular job for
those runs, keep it instead. Use one of your defined stages if you have
custom stages.

Only the default branch selects `release`, including a web run on that
branch. Ordinary feature branch pushes and tag pushes select none of
these jobs. A web run on a tag selects the scan and `verify` only.
Both regular jobs require the scan to pass. Replace only the release
echo with your trusted release step or add the mandatory dependency to
your existing release job. Keep its other prerequisites. Ensure all
release pipelines also select the scan. For tag releases, preview with
[`--include-tags`](#gate-release-tags) and check the parent permits tag
pipelines before enabling that release path. Keep the dependency mandatory and the
scan blocking. For a new pipeline, append the same release job without
the include. Setup never edits the parent or overwrites an existing
include. Compare a fresh preview with local changes before updating.

### Connect an existing deployment

Preview prints YAML to stdout. Read stderr for the remaining setup steps.
With an existing parent, `--write` creates only the local file. A successful
write does not confirm that GitLab will run the scan or block deployment.

Suppose `ci/build.yml` supplies the existing `build` job. Apply just the
added lines below to the parent after reviewing the generated file. Skip
entries already present. Keep the existing include and the dependency
that supplies build artifacts.

```diff
 include:
   - local: '/ci/build.yml'  # shared build
+  - local: '/depreach.gitlab-ci.yml'

 deploy:
   stage: deploy
   rules:
     - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
   needs:
     - job: build  # keep build artifacts
+    - job: depreach-sca
+      artifacts: false
   script:
     - echo "Deployment gate passed"
```

Preview again without `--write` to compare the YAML. A second write
returns exit code 4 even if the file is unchanged. Review any local
differences before updating the include. A missing image or a mutable
tag fails with exit code 2 before setup checks the destination.
Commit the reviewed parent and include together.

### Check the combined pipeline

The generated job sets `inherit.default` and `inherit.variables` to
`false`. It selects its own image, declares only its job report as an
artifact and sets `dependencies: []`. It does not need the parent's
default image, cache, artifact paths, `before_script` or `after_script`.
This limits YAML inheritance. Project and runner settings, externally
supplied variables and access controls still need separate review.

Check for a second job named `depreach-sca` in the parent and other
includes. Same-name definitions can change the combined job, including
its commands and permissions. Resolve collisions before enabling the
pipeline. Also check that `workflow: rules` allows each intended pipeline.
An include cannot make a rejected pipeline run. Setup checks file paths
and prints a fragment without reading the parent configuration. Inspect
the merged configuration in your trusted GitLab environment.

The generated `depreach-sca` explicitly sets `allow_failure: false`.
Keep this setting in the combined job and check for rule overrides.
`allow_failure: true` or an `allow_failure:exit_codes` exception for
exit 1 can let a policy block pass. Keep `needs` mandatory, leave the
release job at `when: on_success` and ensure the scan runs for each
release ref. A missing or skipped scan provides no evidence of a pass.
`when: always` belongs on the scan artifacts only.

### Replay the release gate offline

From a DepReach source checkout with its test environment installed, run
the two echo-only release examples against the generated job.

```bash
python -B -m pytest -p no:cacheprovider -q -rs tests/test_gitlab_sca.py -k release_gate_sentinel
```

The test runs the generated shell with a local isolated interpreter,
a synthetic Composer project and local advisories. It invokes the real
scan and brief commands. The dependent command can only print the
message shown in the corresponding example. No keys, registry access
or publication are needed.

| Input | Scan job exit | Dependent echo |
| --- | --- | --- |
| No matching advisories on the default branch or an included tag | 0 | Runs |
| Critical transitive dependency on the default branch, AI disabled | 1 | Blocked |
| Same finding with a timeout, malformed reply or attempted verdict override | 1 | Blocked |
| Same finding with valid advice and a conflicting release decision in provider metadata | 1 | Blocked |
| Same finding on an included tag, protected review skipped | 1 | Blocked |
| Scanner returns success without producing reports | 4 | Blocked |
| Missing or undecodable advisory snapshot, or inventory error in a second service | 4 | Blocked |
| Truncated findings after a passing scan | 4 | Blocked |
| Missing SARIF or required SBOM, or empty brief Markdown after a policy block | 1 | Blocked |
| Empty summary Markdown after an incomplete scan | 3 | Blocked |

The advisory lists no fixed version. The brief keeps fix availability
as `unknown` until separately assessed. The default-branch replay uses
synthetic DeepSeek, OpenAI and Claude responses. With no findings, the
review makes no request. With a Critical finding, a timeout, broken JSON
or extra verdict fields inside the model answer yield no usable advice.
Valid advice can still appear when the provider adds a conflicting
release decision outside the answer. DepReach ignores that decision.

The replay compares every original report byte before and after review.
It checks that logs and artifacts exclude synthetic credentials and raw
response markers, and that the request and advice omit project identifiers.
The original scan reports retain their dependency evidence.

The local harness checks the example YAML and chains the commands on
success. It rejects missing or skipped scans, optional dependencies and
failure exceptions in these examples. Run on Ubuntu for the Linux shell
check. Windows with Git Bash can also run the replay. Use GitLab to
validate merged rules and job selection, then a real runner with the
pinned image to verify permissions, artifact upload on failure and
whether the dependent echo runs. Keep publication disabled during that
check.

### Replay merge requests offline

Run the fork, same-project and conflicting metadata cases with a protected
default-branch push as the control.

```bash
python -B -m pytest -p no:cacheprovider -q -rs tests/test_gitlab_sca.py -k 'release_gate_sentinel and (fork_mr or same_project_mr or mr_metadata or (advice and deepseek))'
```

The replay places fake job, write and provider tokens in the outer shell.
With AI disabled or enabled, both merge requests produce reports and exit
1 for the Critical finding. The scan and brief receive no token markers
in their arguments or environment. Logs and artifacts contain none either.
No provider, update or draft callback runs. Checkout files outside the
report directory stay unchanged. Only the control makes a simulated
review request, with the same blocking exit. A nonempty
`CI_MERGE_REQUEST_PROJECT_ID` or `CI_MERGE_REQUEST_EVENT_TYPE` also
suppresses advice on an otherwise eligible push.

**Keep real secrets out of merge request jobs.** The generated commands
use `env -i` to isolate child processes. The runner shell can still read
any variables GitLab supplies. Enforce trusted CI configuration and a
pinned image, isolate untrusted runners, restrict job token permissions
and withhold write credentials and protected variables from both kinds
of merge request. Validate these controls in GitLab. The synthetic replay
cannot verify host permissions or prevent changes to the job definition.

## Preview a pinned image update

Set `DEPREACH_IMAGE` to the [new reviewed digest](#prepare-a-trusted-runner)
and use the matching CLI. From the existing checkout choose **one**
preview. These examples assume a High threshold and the default VDB
source. Match your current threshold, source and options such as
`--require-complete`, `--include-tags` and any preview or protected review options before comparing.

For a job in `.gitlab-ci.yml`, preview `depreach-sca` in the `test` stage.

```bash
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" --fail-on high --gitlab-layout standalone
```

For a job in `depreach.gitlab-ci.yml`, preview the `.pre` include.

```bash
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" --fail-on high --gitlab-layout include
```

Both commands print YAML without reading or overwriting project YAML.
The layout override rejects `--write`. Without it, an existing parent
selects the include layout. Compare the preview with the existing job.
For an image-only update, change just the reviewed digest and review
any generator differences separately. Keep the existing rules, stage,
permissions and release dependencies. [Check the combined pipeline](#check-the-combined-pipeline)
in GitLab before merging. A local preview cannot validate the merged
configuration or approve a release.

## Migrate an existing depreach-review job

Use previews only. Save the original job, its policy, operator edits and
all references to it in a reviewed revision. Locate the file defining
`depreach-review` and check for other scanner jobs across the parent
and its includes. The generator chooses a layout from file existence.
It does not parse the pipeline, detect duplicate scans or migrate jobs.

1. Choose the same approved image and advisory source. Set `--fail-on`
   explicitly. Plain review defaults to `never` and SCA defaults to
   `critical`. Check any custom flags first. For example, a plain job's
   `--python-version` or `--fetch-kev` has no GitLab SCA setup equivalent.
   Keep the old job if required settings cannot be preserved.
2. Use the matching [layout preview](#preview-a-pinned-image-update).
   For a standalone job, replace only the old job block in the parent
   through review. Keep a regular stage such as `test`.
3. For an included job, replace only the old job in
   `depreach.gitlab-ci.yml`. Keep the existing local include exactly once
   and keep a regular job in the parent.
4. In the same reviewed change, update `needs` and any other references
   from `depreach-review` to `depreach-sca`. Preserve reviewed rules,
   stages, unrelated jobs and operator settings. Check the combined
   configuration for exactly one scan on each intended pipeline and
   verify that release still depends on it. Do not use `--write` for
   this migration.

When migrating a job that scans tags as well as regular pipelines,
add [`--include-tags`](#gate-release-tags) to the SCA preview. Review
custom filters separately. For a tag-only policy, retain the narrower
reviewed rules and verify all mandatory downstream dependencies.

To roll back, restore the original job block and its references together
from the saved revision. Keep the parent and include files in place.
Verify one read-only `depreach-review` job remains and its original
threshold is in effect. Preserve later unrelated edits.

## Gate release tags

The default job selects merge requests, web runs and the default
branch. A web run can target a tag. To also scan ordinary tag pushes,
set the [pinned image](#prepare-a-trusted-runner) and preview the job.

```bash
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" --include-tags
```

Only GitLab SCA accepts `--include-tags`. It appends a rule for all
tags to the same read-only job without changing its threshold, image
or permissions. The job still fetches no earlier job artifacts. Tag
names are used in job selection and never inserted into scanner commands.
For first-time setup, review the preview before adding `--write`.
For an existing SCA job, add the flag to the matching
[layout preview](#preview-a-pinned-image-update). For an older
`depreach-review` job, follow the [migration steps](#migrate-an-existing-depreach-review-job).

The parent pipeline's `workflow: rules` must allow tag pipelines. The
generator cannot override project CI settings, enable runners or
authorize a release. Keep a required `needs` entry for `depreach-sca`
on the release job. Use `artifacts: false` when the release only needs
the gate result.

**Tag-only scans** require a manual override. Replace the entire
`rules` key inside the reviewed job with this fragment. This removes
the ordinary merge request, web and branch rules. Use it only when
no other pipeline depends on the scan.

```yaml
rules:
  - if: '$CI_COMMIT_TAG'
```

**Additional tag scans** use the following rules generated by
`--include-tags`. No manual replacement is needed for this option.

```yaml
rules:
  - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  - if: '$CI_PIPELINE_SOURCE == "web"'
  - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  - if: '$CI_COMMIT_TAG'
```

Both examples scan **all tags**. Scanning a tag never authorizes
publication. Keep the release job's protected release conditions and
other prerequisites. For a minimal tag-only gate, replace the earlier
`release` example with this non-publishing check. Choose an existing
regular stage if your project defines custom stages.

```yaml
release:
  stage: deploy
  rules:
    - if: '$CI_COMMIT_TAG'
  needs:
    - job: depreach-sca
      artifacts: false
  script:
    - echo "Tag gate passed"
```

Keep the scan mandatory and review the full pipeline before enabling
it. A tag-only scan cannot satisfy a required dependency in a branch
release job. Reapply the reviewed rules when refreshing generated YAML.

## Inspect application calls in the job

To collect local call candidates, preview a GitLab SCA job with a
[reviewed image](#prepare-a-trusted-runner) that supports this option.

```bash
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" --application-calls
```

Only `--platform gitlab --sca` accepts this flag. The default job skips
source analysis for the brief. With the flag, only the isolated brief
step receives `CI_PROJECT_DIR` and `CI_COMMIT_SHA` as `DEPREACH_CALLS_ROOT`
and `DEPREACH_CALLS_REVISION`. A missing, malformed or all-zero revision
leaves `workflow_revision` null and records `revision_unavailable` for
affected projects. A nonzero 40-character lowercase hex SHA identifies
the job revision. Independently verify the checkout before trusting it.

Open `sca-brief.html` offline alongside `sca-brief.json` from the same
job. Both can identify source files, lines and symbols. The JSON also
includes source hashes. Restrict artifact downloads to trusted reviewers
and keep these files out of logs, public tickets and model prompts.
The job requires the HTML in addition to the usual JSON and Markdown.
A missing required file [stops the job](#troubleshoot-a-failed-job).
Adding `--ai-preview`
keeps the [dry run](#add-a-dependency-preview-to-the-job) limited to
dependency evidence without application locations, symbols or source.

If a JavaScript or TypeScript call is missing, find the service manifest
in `sca-brief.html` and check its `gaps` in
`sca-brief.json` under `application_calls.projects`.

| Gap | Next check |
| --- | --- |
| `no_application_sources` | Check that the job includes application files under the manifest directory. |
| `node_parser_unavailable` | Check both JavaScript and TypeScript grammars in the trusted scanner image. Rerun the same revision. |
| `node_call_unresolved` | Inspect the import binding and how the application chooses the function, including computed property names. |

A parser failure stops the walk. Earlier files can still supply calls
for several installations. If the only file fails, there is no call site
for that service. None of these gaps establishes that a dependency is
unreachable.

- Python uses the interpreter's parser for `.py` files with pinned
  `requirements.txt` or `requirements-*.txt` inputs. For a single
  root `uv.lock` with `pyproject.toml`, DepReach checks both file
  digests and reconstructs the recorded SBOM for the selected Python
  version and development scope. Only an unambiguous active direct
  requirement from the public PyPI registry with an explicit same-name
  import can receive a `package_call`. A local import alias is supported.
  Distribution-to-module renaming and transitive-only imports are
  unresolved. A local module can shadow the import. Mixed Python inputs,
  conflicting versions, stale files, custom sources or markers requiring
  unrecorded environment values prevent attribution. The check never runs
  uv or imports the package. A matching name cannot prove module ownership.
- In a mixed Python repository, independent uv and Poetry services can live in
  subdirectories. Each service's sources and module checks stay inside the
  directory containing its own lock and manifest. Parent Python project
  declarations or uv configuration inside the checkout prevent this
  attribution. A sibling's same-named import or local module cannot supply
  or suppress a call. A missing uv manifest leaves the selection uncertain.
- For Poetry, the scanner records separate hashes of `poetry.lock` and
  the adjacent `pyproject.toml` (up to 1 MiB). A legacy
  `[tool.poetry.dependencies]` declaration must select a single active
  index release from the main group for the chosen Python version.
  Simple numeric releases, comparisons, `*` and nonzero-major caret
  constraints such as `^1.0` are supported. When present, lock metadata
  must match the supported 2.1 declaration digest and Python constraint.
  Without metadata the comparison establishes compatibility only.
  Membership in the main group alone cannot establish a direct edge.
- The job checks both hashes before and after reading sources and
  reconstructs the recorded SBOM. For example, `demo = "^1.0"` with
  one active `demo` 1.0.0 can receive a `package_call` for `import demo`
  followed by `demo.run()`. A shadowing `demo.py`, optional groups,
  alternate sources, conflicting releases, mixed declarations or stale
  inputs withhold the hint. Older unbound reports remain readable.
  Dependency inventory stays partial because transitive edges have
  not been established. A syntactic hint cannot confirm the installed
  module or reachability of a vulnerable function. Dependency advice
  uses the selected finding's path counts. Review each service separately.
- Pipenv uses the active records in `Pipfile.lock`. The default group
  includes both direct and transitive packages. Development groups are
  excluded with `--omit-dev`. A version marker can select a release for
  Python 3.11 and exclude it for 3.12. Inventory labels an index source
  without proving which registry supplied the import. For example, with
  both `parent` and `demo` locked, removing `demo` from `[packages]`
  leaves the same component without a proven path. The job hashes
  the adjacent `Pipfile` (up to 1 MiB) independently from the lock.
  A narrow spec-6 profile checks the normalized declaration digest,
  one explicit HTTPS PyPI source with certificate verification, an exact
  default pin, a matching Python major and minor, and an active locked
  release from that index. Development declarations, ambiguous records,
  stale inputs and alternative sources prevent a positive hint.
  A same-name import can receive a `package_call` only for a verified
  direct edge. Local modules and standard library names are excluded.
  Without a lock declaration digest the profile remains unsupported.
  The graph stays partial and does not prove installation or runtime use.
- JavaScript and TypeScript use the `node` extra with Tree-sitter and
  both language grammars. For npm, provide a supported `package-lock.json`
  or `npm-shrinkwrap.json` alongside `package.json`.
- For pnpm, use a v9 `pnpm-lock.yaml` and `package.json` at the checkout
  root with one importer. The brief checks the selected snapshots and
  dependency edges against the SBOM. Aliases, peer variants, optional
  dependencies, workspace layouts and platform-specific selection are
  outside this profile. A parent call on an unambiguous route is a lead
  for review. It cannot establish a call to the affected child.
- For Yarn Classic, provide a v1 `yarn.lock` with its root `package.json`.
  The job compares the manifest, lock, root declarations and resolution
  graph with the scan. Grouped descriptors can name one resolution.
  A direct call to one version cannot establish a call to a different
  version under a parent. Shared paths and changed inputs can leave the
  hint `unknown`. Workspaces, aliases, peer contexts, custom resolution
  settings and Berry call hints are outside this profile. The job
  reads the files without running Yarn.
- Missing parsers, ambiguous inputs and changed files leave gaps. Other
  inventory profiles can still have findings with unsupported application
  evidence.
- Analysis reads source without running it. It considers up to 12 affected
  projects, 6,000 directory entries and 128 captured files per project,
  256 KiB per file and 2 MiB per project including JS/TS configurations. It attempts up to
  2,000 installation matches and shows up to five sites per entry in
  the prioritized brief. Check coverage gaps and the full inventory.

A `package_call` names the affected package. A `parent_call` names a
parent dependency. Neither proves execution of a vulnerable function.
Missing candidates cannot establish safety. The scan verdict and
release policy remain unchanged.

### Same package name in two services

The offline fixture `_mixed_service_checkout` in
[`test_gitlab_sca.py`](../tests/test_gitlab_sca.py) scans one checkout
with `--application-calls`. Discovery finds two inputs and three package
instances, including an unaffected npm wrapper. Two findings cover two
affected instances. Both have a syntactic call hint. Neither has a
reviewed target or runtime evidence.

| Project in the first job | Affected package | Local call | Guidance |
| --- | --- | --- | --- |
| 1 / `api/requirements.txt` | `pkg:pypi/demo@1.0.0` | `app.py:2` / `demo.run` | Verify the 1.2.0 candidate |
| 2 / `web/package-lock.json` | `pkg:npm/demo@1.0.0` | `app.ts:1` / `demo.send` | Check upstream for a fix |

The critical npm finding ranks first. The fixture uses `--fail-on any`
and a local advisory snapshot. The job exits 1 with partial Python
coverage. Resolve each call relative to its own manifest directory.

Reproduce the scans and [priority review](#prioritize-one-finding-for-ai-review)
with the development dependencies and Node grammars installed.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k mixed_gitlab_job
```

The test authors each input separately. The scanner never edits the
checkout. The same advisory snapshot covers all four jobs. The mocked
provider receives at most one dependency packet per job.

| Inputs | Priority review | Scan exit |
| --- | --- | --- |
| Both original services | Project 2, npm | 1 |
| Only the npm lock updated to 1.3.0 | Project 1, PyPI | 1 |
| Missing Python manifest, original npm lock | Project 1, npm | 1 |
| Missing Python manifest, updated npm lock | No finding or request | 0 |

Project numbers belong to a single job. Match the manifest, package URL,
advisory and component reference again after a rescan. The last job still
contains Python source. Its `complete_for_inputs` status covers only the
discovered npm lock. A missing manifest can leave no skipped-input record.
Check expected service inputs before using that result to release.

### Compare the scan roots of two GitLab jobs

Use this read-only check after a rescan to see whether a previously
scanned service disappeared. Keep the original policy gate on each job.
The optional comparison reads two saved reports and never fetches a
baseline or edits the job artifacts.

Use two successful or policy-blocked whole-repository scans (exit 0 or 1)
with `--application-calls`, the same advisory snapshot and matching scan
settings. Supply separate, absolute, immutable job directories including
their project artifacts. From trusted GitLab job metadata on one instance,
obtain each numeric project ID and the distinct, nonzero 40-character
lowercase commit SHAs. At each job's completion, record the lowercase
SHA-256 of the original `sca-brief.json` bytes alongside that project and
revision in a trusted store. A checksum supplied by the checkout cannot
authenticate the report. The host must verify project identity, job order
and freshness. The brief records the revision but lacks a GitLab project ID.

From a trusted DepReach checkout, run

```sh
python -B -m scripts.sca_brief --compare-roots \
  --previous "$OLD_JOB" "$OLD_PROJECT_ID" "$OLD_SHA" "$OLD_BRIEF_SHA256" \
  --current "$NEW_JOB" "$NEW_PROJECT_ID" "$NEW_SHA" "$NEW_BRIEF_SHA256"
```

The check validates both briefs (up to 8 MiB each), summaries, findings
and inventories. It compares all findings, including entries omitted
from the brief. Exit 0 means the observations are comparable. Exit 3
reports a gap and withholds the resolved count. The comparison never
authorizes a release or verifies deployment.

| Changes since the two-service job above | Scan exit | Comparison exit | Observation |
| --- | --- | --- | --- |
| Update npm alone | 1 | 0 | One finding resolved, Python still affected |
| Update npm and lose the Python manifest | 0 | 3 | Previous project 1 missing |
| Update npm and intentionally retire the API | 0 | 3 | Same gap, verify the retirement separately |
| Update npm and pin Python to 1.2.0 | 0 | 0 | Two findings resolved within the scanned inputs, Python coverage still partial |

For the missing manifest, stdout contains

```json
{"current_projects": 1, "missing_previous_projects": [1], "previous_projects": 2, "reasons": ["project_missing", "uncertain_findings"], "status": "coverage_gap"}
```

Look up index 1 in the previous job's `summary.json` (first project,
`api/requirements.txt`). A move also loses the original path. Confirm
intent outside the report before accepting a new baseline. A manifest
with an unresolved include can instead yield
`head_package_inventory_missing`. A stale revision, mismatched project
IDs or unavailable evidence produces `observation_unverified`.
For a partial Python inventory, removing a pin can hide a dependency.
A range or a declaration in `requirements.in` cannot establish the new
version. To count the old finding as resolved, the same service must
report a replacement version of the same package. Changed requirements
with unresolved lines or unsupported directives can still leave the
result uncertain. Review the missing inputs and rescan before accepting
the result.

Optional AI output cannot replace a missing observation. Reproduce the
[offline comparison](../tests/test_sca_brief.py) with

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_sca_brief.py -k "compare_roots or mixed_brief_zero"
```

### Go application evidence

The generated job with `--application-calls` does not run Go, fetch
modules or create typed captures. A plain `go.mod` provides minimum
requirements. A supplied `go-deps.json` can establish which package
and module version a build selected. A separate trusted scan can also
supply `--go-calls` and `--go-reviewed-targets` outside the checkout.

| Authored input | Application hint | Static target | Runtime |
| --- | --- | --- | --- |
| `go.mod` requires `v1.2.3` | `unsupported` | `unsupported` | Unmeasured |
| Listing selects `v1.2.4` and imports `example.org/leaf/codec` | `unsupported` | `unsupported` | Unmeasured |
| Same listing, typed direct witness and matching `main.go` | `package_call` at line 4 | `reachable` | Unmeasured |
| Same reviewed scan, source changed before the brief | `unknown` | `reachable` in the recorded build | Unmeasured |

The hint requires one local entry package, a single selected `main.go`
and a direct reviewed call from `main`. Multiple external packages are
supported. The listing and caller hashes, exact import, component reference
and selected module version must agree. A module prefix alone cannot
establish that association. In the two-advisory example, only
`example.org/leaf/codec` receives the line 5 call. The other import,
`example.org/leaf-extra/codec`, retains an `unknown` hint and an
`unsupported` target. An unreviewed advisory can leave the overall
review incomplete while preserving the other package's verified site.
Conflicting files, replacements and unresolved dispatch prevent the hint.
Keep the reviewed inputs and checkout immutable and independently trusted.

The example finding is High. The generated job's default Critical gate
returns 0. With `--fail-on any` the same finding returns 1. The application
hint never changes that decision. Reproduce the offline comparison from a
development checkout with
`python -B -m pytest -q tests/test_gitlab_sca.py -k gitlab_go_site`.

## Read the result

A generated `depreach-sca` job can report a policy block alongside a
coverage gap. For example, a partial inventory can still contain a
Critical finding.

```text
DepReach next step: Resolve gaps in the scan
DepReach scan exit 1. Policy blocked release. Review the findings and local agent brief.
```

The job selects one fixed suggestion locally. Inspect the private
artifacts for package names, affected copies and other pending actions.
The optional provider preview sends no request. If the suggestion or
preview is unavailable, the original scan exit still applies. Missing
required reports or a failed brief remain job failures.

The job requests artifact upload even on failure, with seven days of
retention. Download the current job's `.depreach-ci/<job-id>/` directory
and restrict access to it. Missing artifacts or a failed job are not
evidence of a clean scan.

A missing, empty or non-numeric `CI_JOB_ID` stops setup with exit 2.
The runner must supply an absolute Linux checkout path in
`CI_PROJECT_DIR`. Missing, relative or inaccessible directories, regular
files and checkouts the non-root user cannot write stop setup with exit 4.
These checks run before scanning, so expect no new reports. Keep the
runner's predefined job ID and give the image user a fresh, writable
checkout. Paths containing spaces are supported.

Each job needs a fresh numeric ID directory. The scanner refuses a
pre-existing output directory or a linked ancestor. A sibling report
under an earlier ID is outside the job's artifact path. Upload is
requested even on failure, so an old file at a conflicting path could
still match the upload rule. Discard such artifacts and retry in a fresh
checkout. Never reuse a previous job's report to satisfy the gate.

| Exit | Meaning |
| --- | --- |
| 0 | Policy passed. Review coverage, especially when using `never`. |
| 1 | Findings triggered policy. Check the log for any subsequent report failure. |
| 3 | Incomplete check, for example no versions checked or gaps under `--require-complete`. |
| 4 | Operational failure, including a missing report or failed brief after scan exit 0. |
| Other | Setup or execution failure. Investigate the runner and image. |

For a completed scan, open `index.html` or `summary.md`, check
`summary.json` for policy and gaps, and use `findings.json`,
`results.sarif` and the per-project SBOMs for investigation. The first
project has `project-0001/sbom.json`. If `projects` is empty, there is no
project directory to open. The default job omits the DeepSeek preview.

`sca-brief.md` and `sca-brief.json` provide local guidance for statuses
0, 1 and 3. A missing required file or brief failure stops the job.
The brief cannot change the scanner verdict. Inventory evidence alone
does not establish runtime reachability or exploitability.

### Troubleshoot a failed job

Keep the release blocked during investigation. Share only the stage
and exit code in public logs. Review artifacts privately without exposing
tokens, environment variables, package names or project paths.

| Job message | First check |
| --- | --- |
| `DepReach scan exit 1` | Policy blocked the release. Review the current findings and policy before retrying. |
| `DepReach scan exit 3` | Check which inputs and versions were inventoried and which checks are incomplete. |
| `DepReach scan failed` | Check the pinned image, fresh checkout and advisory source. Inspect the error stages in the current job's summary if available. |
| `DepReach needs a checkout writable` | Give the non-root image user write access to a fresh checkout through the runner configuration. |
| `DepReach scan missing a required artifact` | Check free space and write permissions. Retry with a new job ID and fresh checkout. |
| `DepReach could not generate the local agent brief` or `DepReach brief missing a required artifact` | Check the required brief outputs and [recover locally](#recover-a-missing-brief-offline) only with intact scan evidence. |

A scanner error stops the job before the brief or optional AI step.
In a private `summary.json`, an `advisories` error can mean a missing or
unreadable snapshot. A `scan` error can mean one service failed inventory
even though another produced Critical findings. Keep those findings open.
The error takes precedence over a triggered policy.

If a mandatory artifact check or brief generation fails, the diagnostic
includes the original scan exit. The job preserves a nonzero scanner
status, including 1 and 3. A scan exit of 0 becomes job exit 4 in this
case. The message about the missing or invalid evidence takes precedence
over any suggestion to proceed. Preserve the remaining artifacts and
retry in a fresh job. The [offline replay](#replay-the-release-gate-offline)
exercises these failures with synthetic inputs and interrupted writes.

If the job reported success but the download is missing, check artifact
upload and retention for that job. Run a fresh scan if the evidence is
lost. Never substitute another job's files.

### Choose a review step offline

Use a trusted working directory and the same installed DepReach version
as the job. For example, read the downloaded brief from job 42 locally.

```bash
depreach next-step < .depreach-ci/42/sca-brief.json
```

If the job exited 1 and the suggestion is `Review the missing path evidence`,
keep the release blocked. [Match each installation](#match-entries-to-services)
and check which calls lack evidence. Read the full findings if `omitted`
is positive. The default job leaves update verification at `not_run`.

An agent can pipe the same private UTF-8 document to stdin without a
checkout or API key. The reader uses only stdin, ignores provider
settings and works from any directory. Generated jobs run the same
reader through the isolated Python module in the pinned image.
Exit 0 means a suggestion was produced. It cannot change the scanner
exit code or authorize release. Invalid input, duplicate keys, unsupported
versions or more than 8 MiB give a fixed diagnostic and exit 4. If the
file is missing, the shell can fail before DepReach starts. Follow the
[recovery steps](#recover-a-missing-brief-offline) in either case.

Send one UTF-8 document without a byte order mark (BOM). Both LF and
CRLF work. Blank input, a leading BOM and trailing non-whitespace data
are rejected. In Windows PowerShell, use UTF-8 without a BOM for
`$OutputEncoding` when piping text to Python.

Common suggestions point to evidence in the same private report.
The last two examples require a separate trusted CLI run with a
mitigation policy or isolated verification.

| Suggestion | Evidence to inspect | When to rescan |
| --- | --- | --- |
| Review all findings in the full report | `omitted`, project findings and SBOMs | After addressing the affected copies, including omitted ones |
| Resolve gaps in the scan | [Checked versions and skipped inputs](#when-a-repository-has-no-usable-inventory) | After restoring missing inventory or checks |
| Review the missing path evidence | [Per-copy call evidence](#match-entries-to-services) and analysis limits | When entrypoints or reviewed targets change |
| Verify the proposed update in isolation | Parent constraints and the proposed lock changes | After testing the candidate and again after merging |
| Test a temporary restriction in isolation and set a review deadline | [Upstream assessment and expiry](#refresh-an-expired-assessment) | When the advisory changes or the control expires |
| Investigate the failed or blocked checks | [Before and after results](#check-a-draft-against-the-merged-commit) in `verification.json` | After correcting the baseline or proposal |

### Select one service for review

A trusted host can call `scripts.sca_brief.select_service` on an immutable
GitLab job. Supply the absolute job directory as a `Path`, authenticate
the project, job, revision and brief digest independently, and provide a
current tuple of one to eight permitted service directories. For example,

```python
from scripts.sca_brief import select_service

selection = select_service(
    job, revision=revision, brief_sha256=brief_sha256, allowed_services=("api", "web")
)
```

A `review` result gives one-based `project_index`, `finding_index` within
that project and `installation_index` within that finding's component
references. They apply only to this job. Bind them to the authenticated
service manifest, package and installation before using a trusted local
checkout. Never construct commands or choose a checkout from report text.
An `abstain` result carries a reason. A tie (`ambiguous_priority`), a
blocked first risk (`priority_blocked`) or a revoked directory
(`outside_scope`) stops selection. Do not silently skip to another entry.

The host still chooses the service mapping, checker profile, trusted
advisory and release snapshots, cache and current approval policy. It must
independently approve the base revision and receipt digest for npm or
supply a `PythonApproval` for an exact Python pin. Only a separate trusted
host can stage the approved bytes, validate the complete change and
authorize delivery. Selection grants no permission and starts no checks.

Run this example with the development environment and simulated checker
and draft transport.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_sca_brief.py -k selected_service_draft_keeps_the_repository_gate
```

The example changes service order and refuses stale approval. Both
services use `demo@1.2.0`. One confirmed npm draft leaves the original
scan at exit 1. A separate synthetic checkout with the npm update still
exits 1 because the Python pin remains affected. The two-job comparison
counts one resolved finding and one remaining finding.

### Prepare one verified change in a trusted process

The generated `depreach-sca` job remains read-only. Preparing a change
requires a separate trusted host with an isolated checker and an
independent source of approvals. To exercise the whole handoff offline
from a development checkout with test dependencies already available, run

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k prepare_candidate
```

The tests use authored archives and simulate the checker transport.
They perform real proposal selection, inventory comparison and rescan,
then check a disposable copy against an independently supplied change list.
They never install the packages, execute their code or contact GitLab.

For one end-to-end example from a trusted development checkout, run

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k prepare_candidate_uses_the_completed
```

The `prepared_npm_example` fixture gets an expected receipt from a separate
synthetic run before calling `prepare_candidate`. It simulates the checker
and uses the returned bytes only in a disposable copy. The example checks
both the direct and nested installation, calls `candidate_files`, then
compares every file in the two synthetic trees and calls `candidate_delta`.
Only the complete update passes the base revision, candidate revision and
approved receipt digest to an in-memory draft consumer.

The same command exercises a partial lock update, a replaced lock, an
extra edit, an incomplete comparison and a stale candidate revision.
It also reuses a previously valid comparison after replacing a test file
on either side. Each case must leave the consumer untouched. The original
scan still exits 1. No credential, Git operation, package execution or
GitLab request is needed.

The example crosses several host boundaries. The repair API returns bytes
in memory after approval. The fixture copies the tree and applies those
bytes with `ci.apply_updates`. The test host provides the candidate
revision and complete comparison. The example then rechecks approval,
validates that comparison and asks a simulated consumer to record a draft.
A successful `candidate_delta` alone stops at the comparison. The generated job performs none of these host operations.

To exercise a lost response after a simulated draft was recorded, run

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k prepare_candidate_reconciles
```

The example checks current approval and the host comparison again on each
attempt. A revoked or mismatched approval stops the retry before it reaches
the consumer. `candidate_delta` checks the supplied revision pair, change
list, approved repair evidence, comparison and rescan against the local
inputs. Changing the candidate revision requires a fresh host comparison
even when the file bytes are identical.

The test consumer models one repository and remembers one draft per
base revision, candidate revision and approved receipt digest. A retry
after a lost response finds the recorded draft. A newly verified revision
has a distinct identity. This in-memory example models sequential retries
only. A real host must authenticate the repository and revisions, keep
snapshots immutable, supply a complete comparison, check current approval
and delivery permissions, and reconcile uncertain responses before retrying.
It must scope durable records to the repository and coordinate concurrent
requests. The engine does not create drafts or guarantee deduplication.

### Request a draft through a trusted host

Use `scripts.gitlab_sca.request_draft` with the same trusted inputs as
`prepare_candidate` and three host callbacks. The generated job never
invokes this API. To exercise one invocation and a retry entirely offline,
run the following from the development checkout.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k request_draft_rechecks
```

1. `stage(proposal)` receives the approved filename and byte pair as one
   tuple. Prepare or reuse a disposable snapshot and return its absolute
   path, authenticated candidate revision and complete `HostDelta`. Keep
   the original and the staged snapshot immutable. Use the same candidate
   revision for retries of this repair.
2. After validation, `lookup(identity)` checks for an existing draft in
   this repository. Return exactly `True` for present or `False` for
   confirmed absence. An inconclusive response prevents a new request.
3. After confirmed absence, the engine rechecks current approval and the
   candidate comparison. The host's `request_once(identity)` must enforce
   current permissions and atomic deduplication and return `True` only on
   confirmation. Both callbacks use the tuple of base revision, candidate
   revision and approved receipt digest. Scope it to the repository.

The result is `refused` for failed prerequisites, `existing` for a known
draft, `confirmed` for a confirmed request or `unknown` for an ambiguous
lookup or request. Reconcile uncertain delivery before retrying with a
fresh report directory and the same authenticated inputs. The example
uses an in-memory ledger and simulated checker. Durable state, concurrent
requests and any GitLab transport remain the host's responsibility.

An `existing` result describes historical delivery only. Approval may
change during lookup. If the record exists, no new request is issued.
If lookup confirms absence, changed approval blocks creation. A later
retry with revoked approval stops before lookup. Check current authority
independently before any further operation on an existing draft.

Bind each approval, staged snapshot, comparison and ledger to the same
authenticated GitLab instance and immutable project ID. Two projects
can share both revision IDs and the repair digest. The callback identity
contains only those three values. Keep project identity in the trusted
host context and keep credentials, access tokens and file bytes out of
the key. A shared store needs a unique key over the instance, project
and identity tuple. Atomically claim it before issuing a request, check
current authority at delivery and reconcile an uncertain claim against
that project's drafts before any retry. Revocation must block new
requests without deleting the historical record.

### Persist delivery across retries

A trusted host can use `scripts.gitlab_ledger.DraftLedger` with
`request_draft`. Provision once with `DraftLedger.initialize(path)` in a
protected directory on a persistent local filesystem. Use a separate database
per GitLab instance and a trusted numeric project ID. All processes for a
project must share the same database. Keep it outside the checkout, runner
artifacts and untrusted jobs. Do not initialize a new file on each attempt.

Use the same trusted instance for the ledger, page reader and delivery.
Pin both branches for the lifetime of the approval. Supply the approved
identity independently of the callback argument and the list results.

```python
from functools import partial
from scripts.gitlab_ledger import DraftLedger
from scripts.gitlab_lookup import lookup_for_request

ledger = DraftLedger(path, project_id)
expected = (approved_base_sha, pinned_candidate_sha, approved_receipt_sha256)
callbacks = {
    "lookup": partial(
        lookup_for_request, approved_identity=expected, ledger=ledger,
        project_id=project_id, source_branch=source_branch,
        target_branch=target_branch, get_page=get_page,
    ),
    "request_once": lambda key: ledger.request_once(key, deliver),
}
```

Pass `**callbacks` alongside the existing trusted inputs and staging callback.
The host supplies `deliver(key)`. Recheck permission and the staged revision
there, issue one request with transport retries disabled, and return exactly
`True` only after verifying the matching draft. The ledger records the base
revision, candidate revision and receipt digest before calling the transport.
Use the same identity across retries. A different candidate is a new request.

A crash or lost response leaves a pending reservation. Even a crash before
the send can leave it pending. A retry returns `unknown` without another
send. After independently verifying a matching delivery in GitLab, the host
can call `ledger.confirm(key)` to record it. Never clear a reservation on a
timeout. Missing storage also blocks delivery. Protect backups against
rollback and reconcile any restored state before enabling writes.

The host supplies a read-only `get_page(path, params)` returning
`(status, rows, next_page)`. Preserve the requested filters and page
number. Use an empty string only for a verified final page. Missing
pagination data must stay unknown. The adapter checks the ledger first.
For a new identity it converts a single matching open draft's numeric
`iid` (including `1`) to `True`. Only a verified empty list returns
`False`. Ambiguous results or incomplete pagination return `None`.
Do not use `bool(lookup_draft(...))`, which would treat uncertainty as
absence.

After a lost acknowledgement the reservation blocks another send, even
if the list is empty. A list match alone cannot confirm delivery. For
`ledger.reconcile`, supply a `CreationRecord` from independently
authenticated creation evidence for the same instance, project, branch
pair, identity and draft number. Without that evidence leave the
reservation pending.

#### Decode an authenticated page offline

An optional [decoder](../scripts/gitlab_lookup.py) converts one complete
response into the tuple above or returns `None`. This is a conservative
host contract tested with synthetic data. Compatibility with a running
GitLab instance or proxy has not been established.

```python
from scripts.gitlab_lookup import decode_page


def make_get_page(read_page):
    def get_page(path, params):
        page = params["page"]
        status, header_pairs, body = read_page(path, params)
        return decode_page(status, header_pairs, body, page=page)

    return get_page
```

The trusted host supplies `read_page`. Authenticate the instance, project
and response, preserve the complete query and check that all pages belong
to the same consistent result. Enforce time and size limits while reading.
Reject redirects, incomplete transfers and changed filters. If the host
cannot establish completeness, return `None` from `get_page` or raise a
read error. A valid JSON prefix alone cannot establish completeness.

- Supply integer status `200`, a list or tuple of original string pairs
  and at most 1 MiB of uncompressed UTF-8 JSON bytes. Preserve duplicate
  fields for rejection. Never turn headers into a dictionary, join repeated
  values or fill in a missing header. The decoder accepts at most 64 pairs
  and 16 KiB of ASCII names and printable ASCII values combined.
- Require exactly one `X-Page` matching the requested page and one
  `X-Next-Page` containing the next consecutive page number or exactly
  `""` on the final page. Numbers use decimal digits without padding.
  Missing, duplicate (case-insensitive) or conflicting fields give
  `None`. The limit is five pages of at most 100 objects each.
- Optional `X-Prev-Page`, `X-Per-Page`, `X-Total`, `X-Total-Pages` and
  `Content-Length` must agree with the page evidence. The first page has
  an empty previous value. An empty result has one final page. Reject
  empty intermediate pages, duplicate JSON keys at any depth, invalid
  JSON, non-finite numbers and truncated bodies. This format excludes
  Link or cursor pagination, byte ranges, transfer encodings, compressed
  data and content types other than `application/json` with optional UTF-8
  charset.

Only a complete lookup can establish absence. The decoder cannot grant
delivery permission. Leave uncertain reservations pending and use the
[existing creation checks](#check-a-draft-creation-response-offline).

#### Offline acceptance check for an explained npm draft

From the development checkout, run this command with the test dependencies
already installed.

```bash
python -B -m pytest -p no:cacheprovider -q \
  tests/test_gitlab_sca.py::test_request_draft_with_read_only_lookup_and_ledger \
  tests/test_gitlab_create.py::test_description_choice_cannot_reopen_delivery \
  tests/test_gitlab_create.py::test_review_checklist_cannot_reopen_delivery \
  tests/test_gitlab_create.py::test_invalid_review_options_refuse_before_reservation
```

The two-copy npm example uses `request_draft`, a lookup scoped to one
project and branch pair, the [creation adapter](#check-a-draft-creation-response-offline)
and a temporary SQLite ledger. The checker and GitLab transport are simulated.
No packages run and no provider is contacted. The original checkout and
scan reports stay unchanged.

With `include_description=True`, the sender receives one draft with the
fixed review instructions below. The description contains no branch names,
package names, paths, prompts or provider text. The default request omits
the field. Both modes require the approved receipt, comparable baseline
and candidate tests and a rescan of both installations.

| Scenario | Result | Host activity |
| --- | --- | --- |
| Direct and nested copies of `leaf` rescan at `1.1.0` and the simulated tests pass | `confirmed`, then `existing` | One write on the first attempt, none after reopening the ledger in the other mode |
| Candidate tests fail after a passing baseline | `refused` | No staging, lookup, reservation or write |
| The rescan omits the nested copy despite a complete lockfile | `refused` | No staging, lookup, reservation or write |
| The approved target revision changes during staging | `refused` | No lookup, reservation or write |

The command also checks the exact description and verifies that switching
modes cannot resend a pending or confirmed request. It covers an existing
draft numbered 1, ambiguous and incomplete results, and a lost acknowledgement
followed by a read-only retry and reconciliation.

The ledger covers one host. It cannot authorize delivery, verify a merge or
coordinate replicas with independent disks. The GitLab transport remains a
host responsibility. The generated job stays read-only.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_ledger.py
```

#### Isolated npm draft check on Linux

The [Node smoke job](../.github/workflows/tests.yml) also runs the following
cases. On a Linux runner with Docker and the pinned Node image already
provisioned, set `DEPREACH_NODE_SMOKE_IMAGE` to the full local image ID
as in that job. Run from the development checkout.

```bash
python -B -m pytest -p no:cacheprovider -q -rs \
  tests/test_npm_stable_smoke.py::test_gitlab_draft_linux_smoke
```

The cases skip outside Linux or when the variable is empty. A local
`docker image inspect` must resolve the checker's pinned digest to that ID.
The checker runs two authored `node:test` tests against synthetic tarballs
in isolated baseline and candidate containers with networking and pulls
disabled. The GitLab host callbacks are simulated. No live draft is created.

- With `leaf@1.1.0`, the baseline passes and the test through `exporter`
  fails on the candidate. `request_draft` returns `refused` before approval,
  staging, lookup or delivery, even though the rescan passes.
- With `leaf@1.1.1`, a separate verified run supplies the expected receipt
  for the synthetic approval. Both installations under `wrapper` and
  `exporter` must appear in the updated lockfile and rescan. The request
  produces one explained draft, then returns `existing` on retry with the
  same SQLite ledger.

The ordinary `test_two_copy_draft_without_docker` cases check that a missing
checker blocks both versions before approval. They do not execute Node.

### Check a draft creation response offline

The optional [creation adapter](../scripts/gitlab_create.py) supplies
`deliver(identity)` inside `DraftLedger.request_once`. It has no network
client. Use it only in a trusted host after the candidate checks and
[read-only lookup](#persist-delivery-across-retries). The generated
GitLab job stays read-only.

Keep the ledger and lookup from the preceding example. Replace the
`request_once` callback with the following binding. The host supplies
the approved scope independently of the request and all three callbacks.

```python
from scripts.gitlab_create import DraftApproval, request_once

approved = DraftApproval(instance, project_id, source_branch, target_branch, expected)
callbacks["request_once"] = partial(
    request_once, ledger=ledger, instance=ledger_instance, approved=approved,
    current=current, create=create, observe=observe,
)
```

By default the host sends only the branch pair and draft title. To include
fixed review instructions, add `include_description=True` to the `partial`
binding above in trusted host code. The adapter accepts only a Boolean.
It rejects custom text and other values before reserving delivery. Leave
this choice outside the scanned project and any model response.

With `include_description=True` and the default `review_kind=None`, the
`description` field contains exactly these two paragraphs.

> This draft proposes a dependency update to address a reported vulnerability. Human review is required.
>
> Compare baseline and candidate test results for regressions. Check parent constraints and verify the rescan covers every affected installation, including direct and transitive copies. Confirm compatibility and assess any remaining risk before approval.

For a checklist, the trusted host selects the kind from the independently
approved change. For example, add `include_description=True, review_kind="npm-lock"`
to the same binding for an npm lockfile update. The adapter keeps the first
paragraph and replaces the second with three unchecked items. The first
two depend on the kind. The last asks reviewers to compare baseline and
candidate tests and rescan before approval.

| Host selection | Review focus |
| --- | --- |
| `npm-lock` | Direct and nested copies, parent constraints and lockfile scope |
| `python-pin` | Exact version, runtime compatibility and conflicts with other installed copies |
| `python-hash-pin` | Trusted wheel origin, approved SHA-256 and exact pin |

Only these exact built-in strings are accepted with `include_description=True`.
A kind without that flag, custom text or malformed options cause the adapter
to return `None` before any callback or reservation. No project metadata or
model output enters the description.

Neither option grants permissions or changes the approval or ledger key.
Switching checklists cannot resend a pending or confirmed request, edit
an existing draft or bypass the independent checks.

Use a lowercase host name with an optional port for the instance.
`ledger_instance` comes from trusted storage configuration. Use short
branch names such as `updates/service` and `main`. Keep that branch pair
fixed for the identity's lifetime. The ledger key omits the branches.

1. `current()` returns a fresh `scripts.gitlab_create.CurrentRefs` with
   the current approval, a Boolean delivery permission, the observed
   source SHA and the observed target SHA. Read these from trusted
   state before delivery and again after the attempt. The source must
   still point to the candidate and the target to the approved base.
2. `create(instance, path, fields)` receives the approved instance,
   `/projects/<numeric-id>/merge_requests` and the fields described above.
   Disable retries. Return `(201, row)` for a created draft. These fields
   carry no credentials, file bytes or receipt.
3. `observe()` must independently authenticate this specific creation.
   Return `(CreationRecord, row)` using the host's creation evidence and
   an authenticated draft observation. Both rows must identify the same
   positive integer `iid`, source and target projects, branches and
   candidate `sha`, with `draft=True` and `state="opened"`. The record
   must also bind the instance and all three approval pins. Never derive
   this evidence from the create response or a list match alone.

Return unknown evidence when any check is inconclusive. The adapter
cannot authenticate a callback or make two ref reads atomic. The host
must protect the refs during the operation. After a reservation, even
a lost reply or a failed final check leaves delivery pending. Reopening
the same ledger prevents a second send. Use the existing reconciliation
procedure. A confirmed delivery grants no merge authority.

Replay with synthetic observations and a temporary SQLite ledger.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_create.py
```

#### Decode one creation response offline

The optional `decode_creation` helper accepts the status, original header
pairs and complete response bytes from the trusted host. It uses the
[same response limits and encoding checks as the page decoder](#decode-an-authenticated-page-offline).
The host must authenticate the endpoint and check transport completeness.
This contract has been exercised with synthetic responses only.

```python
from scripts.gitlab_create import decode_creation


def make_create(send_once):
    def create(instance, path, fields):
        status, header_pairs, body = send_once(instance, path, fields)
        return decode_creation(status, header_pairs, body)

    return create
```

Use this callback only inside the protected `request_once` reservation.
The host supplies a single attempt with redirects and retries disabled.
Existing callbacks returning `(201, row)` directly remain supported.

The decoder requires integer status `201` and one JSON object describing
an open draft. Source and target projects must agree. If present,
`project_id` must be the same positive integer. Pagination fields,
arrays, conflicting IDs, duplicate header names or JSON keys, malformed
UTF-8 and truncated responses give `None`. A syntactically valid reply
can still belong to another project or commit. The adapter checks the
approved identity and requires independent `observe()` evidence before
confirmation.

After an uncertain write, reopen the same ledger. A pending reservation
blocks a second send. Use `ledger.reconcile` with an independently
authenticated `CreationRecord` and a fresh, complete read-only lookup.
If either is unavailable or inconsistent, keep the reservation pending.

### Retry one approved Python pin offline

Run the following test from the development checkout.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k python_repair_walkthrough
```

The example uses `prepare_candidate` to capture a separate reference run,
then calls `request_draft` with the `unittest` profile, a local release
snapshot, inert wheel files and a simulated checker and host. It updates
`demo==1.2.0` to `demo==1.3.0` only in a disposable export. The original
`requirements.in` permits both versions. The generated job still only scans.
No container, package code or GitLab service runs in this test.

For npm the approval pair identifies the base commit and repair receipt.
For this Python case the trusted callback must return
`scripts.gitlab_sca.PythonApproval(revision, receipt_sha256, before_sha256, after_sha256, advisories)`.
Independently approve the base revision, the successful reference run's
`repair_evidence.sha256`, both raw `requirements.txt` digests and the absolute
`Path` to the same local advisory snapshot. Keep the approved wheelhouse
outside both exports. Never authorize a retry from its own report.

| Attempt | Result | Host effect |
| --- | --- | --- |
| Proposed suite fails after a passing baseline | `refused`, repair exit 3 | No staging or lookup |
| Both suites pass with the failed run's receipt supplied | `refused` | No staging or lookup |
| Both pass with the approved receipt and complete comparison | `confirmed` | One simulated request |
| Fresh report, same approval and immutable candidate revision | `existing` | Second lookup, no second request |

The same command also runs a separate integration test with a temporary
SQLite `DraftLedger`, scoped read-only lookup and the create adapter.
Each attempt reopens the database and rebuilds the host callbacks. The
test simulates a host restart within one process. With approval withdrawn,
a new run returns `refused` before staging, even after a confirmed write.

| Synthetic host evidence after one write | First result | Retry with fresh approval |
| --- | --- | --- |
| Matching creation record and independently observed draft | `confirmed` | `existing` |
| Valid 201 response without independent evidence | `unknown` | `unknown` |

Each case creates exactly one synthetic draft across all attempts. Without
independent evidence, the reservation stays pending until reconciliation.

The Python handoff requires a resolved single root, one exact pin, matching
wheel and suite evidence, and a fresh advisory check of both selections.
Use clean exports without excluded files, including Git metadata. Only
the approved pin may change. The project still reports `partial` coverage.
A draft gives no assurance about the deployed environment or merged commit.

#### Isolated Python draft check on Linux

The [Python smoke job](../.github/workflows/tests.yml) includes these cases.
On a Linux runner with Docker and the pinned Python image already present,
set `DEPREACH_PYTHON_SMOKE_IMAGE` to its full local ID as in that job.
Run from the development checkout.

```bash
python -B -m pytest -p no:cacheprovider -q -rs \
  tests/test_python_checker_smoke.py tests/test_hashed_pin_smoke.py \
  -k gitlab_draft
```

These cases skip outside Linux or without the image ID. They check the
local ID against the built-in digest before running the isolated
`unittest` checker with synthetic wheels and no network. Only the host
interactions are simulated. No live merge request is sent.

The example declares `demo>=1` in `requirements.in` and proposes a change
from `demo==1.0` to `demo==1.1` in `requirements.txt`. A separate verified
run supplies the receipt for the synthetic approval. Both runs must match
the expected test case identity on both sides. One explained draft is
confirmed, and reopening the same ledger returns `existing` on retry.
The checkout stays unchanged and coverage remains `partial`.

The following cases must stop before approval or delivery.

| Fixture | Reason |
| --- | --- |
| Candidate wheel returns the wrong value | The baseline passes and the candidate fails. |
| A local package in the test directory shadows the wheel | The loaded version stays at 1.0 and fails the candidate's pin assertion. |
| The baseline test is skipped | The baseline fails and the candidate does not run. |
| Both sides pass one test with different names | The test case digests differ. |
| The pin includes a verified `--hash` | Even with one resolved root and matching tests, the current GitLab approval contract only accepts a plain pin. |

The portable `-k draft_without_docker` tests check that an unavailable
checker blocks both plain and hash-bound pins without executing a wheel.

### Compare a single hash-bound Python pin offline

Use the [read-only helpers](../scripts/gitlab_sca.py) for one root
`requirements.txt` line in the exact form
`name==version --hash=sha256:<64 lowercase hex digits>` followed by one LF.
The same `requirements.in` declaration must allow both versions. The proof
covers one distribution, Python 3.11 and the same isolated `unittest` cases.
Project coverage remains `partial`.

Obtain a `HashedPinApproval` from the trusted host. Supply the authenticated
base revision, the approved repair receipt SHA-256, independent SHA-256
values for both raw pin files and both wheel files, and absolute paths to
the external OSV snapshot, release snapshot and wheelhouse. Keep them,
the report and both checkout exports immutable and disjoint. Never derive
approval from the candidate or its report.

```python
from scripts.gitlab_sca import hashed_pin_delta, verify_hashed_pin


def compare_hashed(report, original, proposed, base_sha, candidate_sha, approval, host_delta):
    evidence = dict(root=original, candidate=proposed, revision=base_sha, approval=approval)
    local_ok = verify_hashed_pin(report, **evidence)
    host_status = hashed_pin_delta(
        report, **evidence, candidate_revision=candidate_sha, delta=host_delta
    )
    return local_ok, host_status
```

- **Local proof.** `True` means the approved files and wheel bytes, checker
  evidence, inventories and repeated OSV lookups agree. It cannot establish
  which commit the host observed.
- **Host comparison.** Supply two distinct, independently authenticated
  nonzero lowercase 40-hex commit IDs from the same repository and a complete,
  unfiltered [HostDelta](#check-a-disposable-candidate-offline) for that pair.
  `matched` requires the full local proof and exactly one `modified` root
  `requirements.txt` with mode `100644` on both sides. The change hashes
  cover raw file bytes in order. Missing or partial evidence, stale revisions,
  a mode change or another edit returns `unknown`, even if local proof passes.
- **Authorization.** Both checks are read-only. Neither result authorizes
  staging, delivery or merge. `request_draft` continues to refuse hashed
  pins. The existing `PythonApproval` remains limited to plain pins.

Run the portable synthetic checks without a provider or package execution.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py \
  -k 'hashed_pin_proof or hashed_pin_delta'
```

The [Linux smoke test](#isolated-python-draft-check-on-linux) also checks
a complete and an incomplete host comparison and a
[post-merge observation](#observe-one-hash-bound-python-pin-after-merge)
after real wheel verification.

### Request a draft for an already staged hash-bound pin

Only a trusted host can opt into this separate Python call. The generated job
remains read-only and `request_draft` continues to refuse hashed pins.
There is no staging callback, Git operation or credential discovery here.

1. Authenticate the GitLab instance, project, branch pair, distinct commits,
   original and candidate exports, and complete `HostDelta` independently.
   Keep the exports, report and dependency sources immutable and separate.
   Reuse the same staged commit and branch pair across retries.
2. Supply `read_pin_approval()` returning the current `HashedPinApproval`
   from a separately verified baseline. This approval covers only the
   [single hash-bound selection](#compare-a-single-hash-bound-python-pin-offline).
   Coverage remains `partial`. Review transitive copies separately.
3. Obtain explicit delivery permission for this draft. Supply an independent
   [DraftApproval](#check-a-draft-creation-response-offline) for the exact
   instance, numeric project, source and target branches, and
   `(base_sha, staged_sha, receipt_sha256)`. The host's `current()` must
   return fresh `CurrentRefs` with that approval, literal `True` permission
   and matching source and target revisions. Enforce these conditions at
   the write boundary too.
4. Bind the protected [ledger](#persist-delivery-across-retries) to one
   trusted instance outside all input trees. Provide the scoped, read-only
   `get_page` and the [creation callbacks](#check-a-draft-creation-response-offline).
   Disable transport retries. The adapter requires independent confirmation
   through `observe()`.

`request_hashed_pin_draft` automatically selects the fixed `python-hash-pin`
checklist for this verified change. Neither the caller nor scanned content
can set the kind. The description contains no package names, paths, hash
values or other project metadata. The generic sender keeps its existing
defaults. This path sends the following text in place of the general review
instructions.

```markdown
This draft proposes a dependency update to address a reported vulnerability. Human review is required.

### Review this update
- [ ] Confirm the trusted wheel origin and approved SHA-256 hash.
- [ ] Check that the exact pinned version matches the approved pin.
- [ ] Compare baseline and candidate tests and rescan before approval.
```

```python
from scripts.gitlab_sca import request_hashed_pin_draft


def request_staged_pin(report, original, staged, base_sha, staged_sha, full_delta,
                       read_pin_approval, delivery, ledger_instance, ledger,
                       current, get_page, create, observe):
    return request_hashed_pin_draft(
        report, root=original, candidate=staged, revision=base_sha,
        candidate_revision=staged_sha, delta=full_delta, approval=read_pin_approval,
        delivery=delivery, instance=ledger_instance, ledger=ledger, current=current,
        get_page=get_page, create=create, observe=observe,
    )
```

The gate repeats the full approval, export, assessment expiry, checker
evidence and host comparison checks before lookup and again after verified
absence. It checks them inside the durable reservation before sending and
after the attempt. It never runs project code.

- `refused` means the request failed a prerequisite before reservation.
- `existing` suppresses another request on a matching lookup or confirmed
  ledger history. A listing alone cannot confirm a pending reservation.
- `confirmed` requires confirmed delivery for this identity.
- `unknown` requires reconciliation. Preserve the ledger and identity.
  A timeout, lost response or revocation inside the reservation can leave
  it pending. Never send a second request to resolve uncertainty.

Run the portable synthetic walkthrough and refusal cases offline.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py \
  -k 'hashed_pin_draft or independent_baseline_and_refuses_request'
```

### Prepare bytes without requesting a draft

A trusted host can use the following Python function. Unlike the tests,
a real call runs project tests in the built-in isolated checker. Use only
an approved immutable checkout and a provisioned checker image. Pass
absolute `Path` objects for the original checkout, a **new** external
report directory, local advisory and npm release snapshots, and an
external cache of approved archives. The revision is the independently
authenticated original commit ID.

```python
from scripts.gitlab_sca import prepare_candidate


def prepare_npm(original, report, base_pin, advisories, releases, cache, get_approval):
    return prepare_candidate(
        root=original, output=report, revision=base_pin,
        advisories=advisories, releases=releases, cache=cache,
        profile="node:test", approval=get_approval,
    )
```

1. Provide a zero-argument `get_approval` callback. After the reports are
   complete and the eligible comparison passes, the caller can consult
   its independent approval record for this repository and revision.
   Return the approved `(base_pin, repair_evidence_sha256)` pair or `None`.
   Never mirror the digest from the new report as approval. A declined,
   missing or stale approval cannot release a proposal.
2. Stop on `None`. Otherwise the result is one relative root filename and
   the immutable before and after bytes. Keep them private and in memory.
   The helper does not apply the update. A saved report alone cannot
   recreate this result.
3. Have the host stage the change in a separate disposable copy only if
   the original bytes still match. Freeze the candidate, authenticate its
   new commit ID and obtain the complete change list from the host.
4. [Check the disposable candidate](#check-a-disposable-candidate-offline)
   with the same report, original revision and approval pair. Discard a
   rejected copy. Keep the original scan gate and all delivery permissions
   separate. A match does not open a merge request.

### Capture the candidate checklist

Run the following command from a trusted DepReach source checkout with its
virtual environment active. Keep the report, original checkout and disposable
candidate in distinct, immutable absolute local directories. The host must
authenticate the original revision and supply the approved revision and
repair evidence digest independently. Freeze all three directories until
the command exits. File rechecks cannot guarantee an atomic snapshot.

```bash
python -B -m scripts.gitlab_sca \
  --draft-prerequisites "$REPORT" --checkout "$ORIGINAL" \
  --checkout-revision "$BASE_PIN" --approved-revision "$APPROVED_PIN" \
  --approved-evidence-sha256 "$APPROVED_DIGEST" \
  --candidate-directory "$CANDIDATE"
```

Capture stdout and stderr separately, with shell tracing off. Exit 0 means
one JSON object was printed on stdout, terminated by LF on Linux or CRLF
on Windows. Require an empty stderr and reject extra output. Exit 4 means
the checklist is unavailable. Preserve the original scan exit in both cases.

Without `--candidate-directory`, the status is `checklist_only`. The five
`checks` fields are `binding`, `scope`, `inputs`, `comparison` and `rescan`.
With a candidate, the status is `candidate_check_only`. A `candidate_files`
value of `matched` comes from the same validation as the five checks.
A missing or stale candidate leaves this field `unknown` and the command
can recover the original diagnostics separately. A file match can coexist
with a failed npm comparison or an unknown Python rescan. It does not
verify the complete [host comparison](#check-a-disposable-candidate-offline)
or authorize a draft.

### Check a disposable candidate offline

A trusted local Python caller can compare an existing repair report with
two immutable checkouts before considering a draft. The generated job does
not supply this evidence. Use a separate trusted repair run that has
already compared the original and proposed project and rescanned the
proposal. Keep the original scan decision in effect.

Supply three disjoint absolute `Path` directories for the report, original
and candidate. Independently authenticate both checkouts in the same
repository. Pin two distinct nonzero lowercase 40-hex commit IDs. Obtain
`approval = (base_pin, repair_evidence_sha256)` from the trusted approval
record. A digest copied from the report alone cannot establish approval.

This offline example consumes a complete host comparison already held in
memory. The two pins are independent of the revision IDs on that comparison.

```python
from scripts.gitlab_sca import HostDelta, candidate_delta


def check_candidate(report, original, candidate, base_pin, candidate_pin, approval, comparison):
    delta = HostDelta(
        comparison.original_revision, comparison.candidate_revision,
        comparison.complete, comparison.total_changes, comparison.changes,
    )
    return candidate_delta(
        report, root=original, candidate=candidate, revision=base_pin,
        candidate_revision=candidate_pin, approval=approval, delta=delta,
    )
```

The host supplies the original and candidate revision IDs, a boolean
`complete`, the full integer `total_changes` and an unfiltered tuple of
`HostChange(kind, old_path, new_path, old_mode, new_mode, before_sha256, after_sha256)`
values from `scripts.gitlab_sca`. Compute lowercase SHA-256 digests over
the raw bytes on each side. Include source edits and mode changes. Leave
`complete` false for any partial, filtered or truncated comparison. The
helper cannot establish that the host supplied the full list or that
the checkouts correspond to the pinned revisions.

- `candidate_files` checks the proposed file and its companion declaration.
  This can still match after an unrelated source edit.
- `candidate_delta` returns `matched` only for one `modified` root
  `package-lock.json` or `requirements.txt`, with the same name and Git mode
  `"100644"` on both sides, exact approved bytes, a passed comparison and
  a complete rescan covering every installation with no remaining findings.
  For npm, it also recomputes the isolated checker's file fingerprints
  for both trees. A substituted source or test file covered by those
  fingerprints invalidates even a previously matching comparison. Keep
  both trees immutable. The host must still cover paths outside the
  checker snapshots, including hidden files. Missing evidence, stale
  revisions and additional edits in the comparison give `unknown`.
- With the approval pair alone, Python returns `unknown`. A trusted caller
  can use [the single-pin approval](#retry-one-approved-python-pin-offline)
  for the isolated wheel selection. Broader Python inventories stay partial.

Neither result grants draft permissions. The caller owns disposal of a
rejected candidate. The helper does not run Git, tests or a scanner, change
the checkout, write a report or contact GitLab. [Recheck the merged commit](#check-a-draft-against-the-merged-commit)
before relying on the result for a release.

### Why a Python merge can still be unknown

Reproduce the boundary with inert wheel bytes and a simulated draft
checker from a development checkout.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k python_merge_job
```

The [single-pin draft](#retry-one-approved-python-pin-offline) passes its
host comparison. A fresh job on the merged revision then records the
approved file digests, the Python 3.11 target and the new package version.
The job exits 0 even when a second service adds an unresolved requirement.
Coverage stays `partial`. The ordinary scan produces the same brief digest
with a complete wheelhouse or one containing only the old wheel.

Even a separate offline scan with `--releases`, `--verify-python unittest`
and `--wheelhouse` resolves the pin graph without running the checker
when there is no new proposal. Replacing the approved wheel's contents
changes the independent wheel validation result, yet leaves the job digest
unchanged. There is no fresh `verification.json` or `verified_inputs`.

Keep the risk open on this evidence alone. Even an independently pinned
brief leaves `merged_candidate` at `unknown` without the separate observation
below. The earlier draft receipt only covers its own comparison.

### Compare one approved Python pin after merge

Run the offline handoff and counterexamples from a development checkout.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k "python_handoff_from_request or fresh_python_observation or observe_python_merge"
```

The example goes through [the trusted draft host](#retry-one-approved-python-pin-offline).
It simulates one confirmed request, then scans a separate export at a new
revision. It checks inert wheel bytes locally without installing packages,
running the application, invoking Docker or contacting GitLab. The new job
still has exit 0 and partial coverage. Only the trusted Python API supports
the additional comparison. The generated job and merge CLI do not perform it.

The trusted host must authenticate the project, revisions, immutable
exports and job origin before using these functions. Keep the original
repair report, original export, merged export, job directory, wheelhouse
and local snapshots separate. Use absolute `Path` objects. Preserve the
numeric job ID as the job directory name. Pin the following inputs outside
the downloaded artifacts in a `scripts.gitlab_sca.PythonMergeInputs` record.

| Source of trust | Fields and checks |
| --- | --- |
| Merge pipeline | `revision`, `job_id` and independently captured `brief_sha256` for the fresh calls-enabled job in this project. The job must scan the same offline OSV snapshot as the observation. |
| Approved change | `before_sha256` and `after_sha256` for the exact root pin bytes, `declaration_sha256` for unchanged `requirements.in`, and `export_sha256` for the full approved candidate using the isolated checker's after-snapshot digest. |
| Runner policy | `python_version` exactly `"3.11"` and `image` exactly the approved digest-pinned `isolated_tests.PYTHON_IMAGE`. Independently verify the actual runner. The API checks target consistency and does not launch or attest an interpreter. |
| Trusted dependency sources | `releases` with `releases_sha256` for the approved release metadata, `wheelhouse` with `wheel_sha256` for the sole compatible universal wheel, and `advisories` with `advisories_sha256` for the current offline advisory snapshot. |

Use lowercase SHA-256 values. The first call belongs to the independent
observer. Preserve its result in a trusted record scoped to this project
and job. The second caller retrieves that record and the original
`PythonApproval` from the approval service.

```python
from scripts.gitlab_sca import merged_candidate, observe_python_merge


def observe(original, merged, job, pins):
    return observe_python_merge(root=original, merged=merged, job=job, trusted=pins)


def compare(report, original, base_revision, approval, merged, job, pins, observed_digest):
    if observed_digest is None:
        return "unknown"
    return merged_candidate(
        report, root=original, revision=base_revision, approval=approval,
        merged=merged, merge_revision=pins.revision, job=job,
        brief_sha256=pins.brief_sha256, python_observation=(pins, observed_digest),
    )
```

The observer rebuilds the one-root graph, checks the selected wheel name,
version and bytes, and queries the current advisory snapshot for that
distribution. The comparison repeats these checks and matches the approved
export, resolved SBOM and wheel manifest. Missing evidence, another job,
a changed target, an extra unresolved requirement or a new finding leaves
the result `unknown`. A `matched` result covers only this declared selection.
It does not verify installed packages, prove deployment, authorize a release
or close a finding automatically.

### Observe one hash-bound Python pin after merge

Use the [original hash approval](#compare-a-single-hash-bound-python-pin-offline)
and the [independent merge inputs](#compare-one-approved-python-pin-after-merge)
for an externally merged change. The trusted host authenticates the repository,
distinct base and merge revisions, fresh numeric job ID and raw brief digest.
The generated scan alone cannot establish job origin, freshness or the actual
wheel bytes. Supply a calls-enabled offline job with `--python-version 3.11`,
development dependencies included and no OS, CPU, libc or Node overrides.
Keep the job outside both exports, the approved report and dependency sources.

The observer rechecks both approved manifest and wheel hashes. It requires
the unchanged root declaration, the exact approved after-export (including
tests), the approved release snapshot and the same selected universal wheel
in the observer's wheelhouse. Pin the current OSV snapshot independently.
The job and observer must use identical snapshot bytes. A newer snapshot
requires a fresh observation even if the selected version remains clean.

```python
from scripts.gitlab_sca import hashed_pin_merge, observe_hashed_pin_merge


def observe_hashed(report, original, base_sha, approval, merged, job, pins):
    return observe_hashed_pin_merge(
        report, root=original, revision=base_sha, approval=approval,
        merged=merged, job=job, trusted=pins,
    )


def compare_observation(report, original, base_sha, approval, merged, job,
                        merge_sha, brief_sha256, pins, recorded_digest):
    return hashed_pin_merge(
        report, root=original, revision=base_sha, approval=approval,
        merged=merged, merge_revision=merge_sha, job=job, brief_sha256=brief_sha256,
        python_observation=(pins, recorded_digest),
    )
```

Record the first result outside the job, bound to the project and job ID.
The second call repeats the proof using that record. Missing inputs, a
swapped brief, a changed export, stale wheel bytes or a new advisory on
the selected version give `None` at observation and `unknown` at comparison.
A missing or mismatched recorded digest also gives `unknown`.

A `matched` result confirms the scoped repair for this one declared
selection. Project coverage stays `partial` and fresh job verification
stays `not_run`. The host has no evidence here of a complete transitive
inventory, post-merge test execution or deployment. These read-only calls
grant no delivery authority. `request_draft` still refuses hashed pins.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k hashed_pin_merge
```

### Check a draft against the merged commit

The generated GitLab job only scans. If a separate trusted job produced
a draft, inspect its [before and after checks](AUTOFIX.md#test-the-project-before-writing)
in `verification.json`. A pass covers the tested proposal. Keep a failed
or blocked retry visible even if an earlier proposal passed.

After merging, [scan the merged commit](AUTOPILOT.md#what-to-do-with-the-result).
Use that job's `summary.json` to check the policy and coverage, then
[match each affected copy](#match-entries-to-services) in the new
project findings and SBOMs. Project positions can change between runs.
If only one service took the update, the other can still block release.
Keep the risk open if the rescan is missing or incomplete.

### Compare an approved npm repair with a fresh job

A trusted caller can compare one root npm repair to a separate GitLab
scan of a merge revision. Use absolute `Path` objects. Keep the two
checkouts and the original repair report disjoint and immutable. Supply
the complete fresh job directory, either exported separately or under
`.depreach-ci/<numeric job ID>` in the merged checkout. The helper is
read-only and does not change either gate.

```python
from scripts.gitlab_sca import merged_candidate


def compare_merge(repair_report, original, base_pin, approval, merged, merge_pin, job, trusted_brief_digest):
    return merged_candidate(
        repair_report, root=original, revision=base_pin, approval=approval,
        merged=merged, merge_revision=merge_pin, job=job, brief_sha256=trusted_brief_digest,
    )
```

The host must authenticate the repository, service, job and both immutable
revisions. Supply distinct nonzero lowercase 40-hex commit IDs. Obtain
`approval` independently as the approved base revision and repair receipt
SHA-256 pair. The trusted job must record the lowercase SHA-256 of the raw
`sca-brief.json` bytes for that merge revision at job completion. Keep
that pin outside the report. Computing a digest from an untrusted upload
does not authenticate it. A copied job with identical bytes cannot prove
its own origin or freshness.

The fresh job needs the calls-enabled brief with
`application_calls.workflow_revision`. The basic scan summary alone
cannot bind a revision. Use the same offline OSV snapshot, Node version,
OS, CPU, libc and development dependency selection as the approved run.
A default scan without those inputs may be inconclusive.

- `"matched"` means the pinned brief links to the fresh summary, the
  original comparison and rescan passed, and the manifest and lock bytes
  match the approved change. The full proposed SBOM, including installation
  references, versions and dependency edges, matches the fresh inventory.
  Coverage and lookups are complete and the job has no remaining findings.
- `"unknown"` means the comparison could not establish that match. Missing
  pins, stale inputs, additional projects, incomplete Python inventories,
  other ecosystems and incompatible targets are outside this comparison.
  Neither result verifies deployment, project execution after merge or
  runtime safety.

#### Replay a two-copy npm merge offline

Run this control from a trusted development checkout with the test
dependencies installed.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k merge_result_preserves_per_copy_evidence
```

The same vulnerable version appears directly and under a wrapper. The
approved repair updates both locations. A synthetic host pins a fresh
GitLab job for each case. The tests use local advisories, simulate the
isolated test runner and invoke the real read-only comparison.

| Fresh lock and inventory | Scan exit | Merge comparison |
| --- | --- | --- |
| Both copies match the approved repair | 0 | `matched` |
| Either the direct or nested copy remains vulnerable | 1 | `unknown` |
| The Linux target excludes the vulnerable nested copy and leaves a required dependency unresolved | 0 | `unknown` |
| The wrapper now shares the direct copy, the lock was reordered or the parent changed | 0 | `unknown` |

In the third case the inventory is partial. An empty findings list cannot
establish that the nested copy was fixed. The test also pairs each job
with an unchanged copy of the approved files. A clean checkout cannot
make unrelated job evidence match. The comparison leaves the reports,
checkouts and original release decision untouched.

#### Run the read-only merge check in trusted CI

To reproduce the command offline from a trusted development checkout, run

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k merge_cli_process
```

The tests prepare temporary inputs and run the actual CLI. They check
exact output for the approved npm change, a stale checkout, changed
report bytes, invalid pins and partial Python coverage. No CI credentials
or provider access are needed.

For a separate trusted CI step, run from a pinned DepReach source checkout
with the trusted virtual environment active. Keep the scanned repository
out of the working directory and Python import path. Disable shell tracing.
The following example assumes a POSIX runner and a fresh private output
file outside both checkouts and report directories.

```bash
set +x
python -E -s -B -m scripts.gitlab_sca \
  --merged-candidate "$REPAIR_REPORT" \
  --checkout "$BASE_CHECKOUT" \
  --checkout-revision "$BASE_SHA" \
  --approved-revision "$APPROVED_BASE_SHA" \
  --approved-evidence-sha256 "$APPROVED_REPAIR_DIGEST" \
  --merged-checkout "$MERGED_CHECKOUT" \
  --merge-revision "$MERGE_SHA" \
  --merge-job "$MERGE_JOB" \
  --approved-brief-sha256 "$APPROVED_BRIEF_DIGEST" > "$MERGE_CHECK_OUTPUT"
```

1. Authenticate the repair job and merge job through the trusted CI host.
   Verify the repository, service, job identities and artifact provenance.
   Pin each checkout to its authenticated commit. Obtain the approved
   base SHA and repair receipt digest from the independent approval record.
   Obtain the brief digest from the trusted merge job record. Never derive
   approval from the downloaded artifacts or a branch name.
2. Capture the process exit and stdout separately from both scan results.
   Exit 0 means the command produced one JSON object. Accept only the
   following two forms, with no duplicate keys or additional fields.

   ```json
   {"status": "merge_check_only", "merge_evidence": "matched"}
   ```

   ```json
   {"status": "merge_check_only", "merge_evidence": "unknown"}
   ```

3. Exit 4 reports `Merge evidence check unavailable.` on stderr. Treat
   any nonzero exit, absent or malformed output, `unknown`, or conflicting
   host evidence as inconclusive. Keep the risk open and obtain fresh
   authenticated inputs. Do not retry with weaker checks.
4. Preserve both original scan decisions. A match covers one approved
   root npm change in that job. It cannot close a campaign, approve a
   release, authorize a merge, or prove deployment or runtime safety.
   The default GitLab job remains read-only and does not run this step.

### Review a release with its own findings

When the proposed release has a finding in this scan, the brief reports
`review_affected_target` for the affected installation and withholds the
candidate version. Check which advisories cover that release, test a
different version in isolation and rescan all affected copies. A missing
version alone cannot establish that the proposed release was rejected.
Optional AI guidance leaves the original gate in effect.

### Recover a missing brief offline

A GitLab retry runs the scanner again and can contact the advisory
provider. To recover just the brief from a trusted job, work locally.

1. Keep each job's original artifacts separate. For example, if job 42
   failed during scanning and job 43 failed while writing the brief, use
   only `.depreach-ci/43/`. Confirm the commit in GitLab. Check that
   `summary.json` has a scan `exit_code` of 0, 1 or 3 and an empty
   `errors` array. Stop if scan evidence is missing or inconsistent.
2. Copy that report tree to a new private directory outside the checkout,
   for example `/work/retry-43`. Preserve the project directories. Exclude
   `sca-brief.json`, `sca-brief.md` and `sca-brief.html` from the copy.
   Reject links and never combine files from different jobs.
3. Use a trusted environment with the same DepReach version installed.
   Unset both `DEPREACH_CALLS_ROOT` and `DEPREACH_CALLS_REVISION`.
   Choose one command for this copy. For a basic JSON and Markdown brief,
   run the following command.

   ```bash
   python -I -B -m scripts.sca_brief /work/retry-43
   ```

   For [application calls](#inspect-application-calls-in-the-job), first
   verify that `/work/checkout-43` contains the exact trusted checkout
   from job 43. Set `JOB_SHA` to the recorded nonzero 40-character
   lowercase hex commit ID. A supplied SHA cannot authenticate the
   checkout. Use this command on a fresh copy without any brief files.

   ```bash
   python -I -B -m scripts.sca_brief /work/retry-43 --calls-root /work/checkout-43 --calls-revision "$JOB_SHA"
   ```

   This also creates `sca-brief.html`. Keep all reports private and
   review project coverage for missing or changed inputs. If the exact
   checkout is unavailable, use the basic brief.

Check the new files and compare `scan_exit_code` with the original
scan. Exit 0 from this command only confirms brief creation. It cannot
clear the failed job or authorize publication. On refusal, preserve the
evidence and investigate the scan inputs before another attempt.

### When a repository has no usable inventory

Check each repository's `summary.json` before combining results. A job
with no manifest or only an unsupported binary `bun.lockb` checks zero
versions. Both return 3 with partial coverage, even without
`--require-complete`. The latter also lists the skipped lock under
`skipped`. The brief warns about gaps even when all its counts are zero.

A mixed checkout can contain a readable npm lock and a skipped input.
When the checked versions have no findings, this can return 0 with
`status: observed` and partial coverage. Choosing `--require-complete`
makes that gap return 3. Report unassessed repositories and skipped
inputs separately from checked versions. A zero finding count alone
cannot clear a group for release.

### Match entries to services

Use positions from one job only. Both indexes start at **1**.

1. Find `project_index` in the `projects` array of `summary.json`.
   Confirm the full `manifest` path and open that project's `artifacts`
   directory.
2. Use `finding_index` in that directory's `findings.json`. The index
   starts over for each project. Do not look it up in the combined
   top-level list.
3. For each brief entry, match `component_ref` against the finding's
   `component_refs`, then inspect its dependency paths and local SBOM.
   The same package, version and component reference can occur in two
   services. A single finding can also have several installations.

The brief prioritizes up to 100 affected instances. The optional
preview selects up to five findings and summarizes their paths across
installations. Match the two indexes rather than row order. For example,
`(2, 1)` means the first finding of the second project. Check `omitted`
in both files. A finding outside the preview can still block release.
Missing evidence can prevent a handoff for the entire scan. Neither an
omission nor an `unsupported` or `unknown` result with a null reachability
verdict establishes that a dependency is unreachable.

### Follow a parent call to the affected copy

In a synthetic [application call report](#inspect-application-calls-in-the-job),
two copies of `leaf@1.2.0` share project 1 and finding 1.

1. Open `sca-brief.html`. The call at `entry.js:4` resolves syntactically
   to `parent.send`. Find its `parent_call` entry in `sca-brief.json`.
2. Match `npm-instance:node_modules/parent/node_modules/leaf` to the
   `component_ref` in `installation_paths` in the first finding of
   `project-0001/findings.json`. Follow its steps through `parent`.
   The separate `leaf.run` candidate belongs to `npm-instance:node_modules/leaf`.
3. Follow **Project coverage** on the parent call card. In this example,
   `custom_resolution_unchecked` flags a `tsconfig.json`. Check its path
   aliases against the deployed build, then verify whether `parent.send`
   calls the affected function in that nested copy. Leave that question
   open until you have evidence.

A local module can shadow a package. For example, a `paths` rule mapping
`leaf` to `./local.js` can redirect an import. With
`custom_resolution_unchecked`, look for `node_path_alias`. DepReach
withholds matching calls under that configuration, including single
wildcard patterns. A match alone cannot prove which file was selected.
Malformed or inherited settings can instead produce
`node_config_unresolved` and withhold calls in that directory tree.
The analysis reads bounded JSON configurations alongside source files
and never follows `extends` or opens alias targets through those rules.
Compare the import with the trusted build's saved resolution trace or
bundle manifest offline. If the selected file is unclear, keep the
installation under review.

### When a Critical finding has no suggested upgrade

Suppose a trusted `depreach-sca` job 42 exits 1 with the default
`--fail-on critical`. Keep the release blocked. Read the downloaded
`.depreach-ci/42/` artifacts locally. No second job or model call is needed.

1. Confirm `exit_code: 1` and `policy.triggered: true` in `summary.json`.
   Open `sca-brief.md` for the next steps and `sca-brief.json` for each copy.
2. Two entries point to project 1, finding 1. Check the first row of
   `project-0001/findings.json`. Match each entry's `component_ref` to a
   component's `bom-ref` in `project-0001/sbom.json`. The installation
   paths show one direct copy and one installed through `wrapper`.
3. With `fix_status: unknown` and `action: check_upstream`, check the
   upstream advisory for a fixed version. If a later scan suggests
   `verify_update`, test the candidate in isolation and rescan both copies.
   Updating only the direct dependency can leave the nested copy affected.

A separate trusted CLI scan with a reviewed `--mitigations` policy can
record an upstream assessment of `no_fix_available`. The brief then
suggests `contain`. The generated GitLab job does not supply that policy.
In a local HTML brief for this trusted scan, follow **Review a temporary
restriction** to compare behavior with and without a proposed control,
then set a review date and rescan. The assessment and the checklist
leave the original release decision in place.
Zero fix hints in a preview describe the supplied evidence only.

Give the reviewer the lockfile and deployment identity, affected
component references, upstream evidence and any reviewed call paths,
configuration and runtime preconditions. If a temporary restriction is
proposed, record its owner, review date and rollback plan. Test the
restriction and affected functionality in isolation. Keep the risk
open until there is evidence for every affected copy. Rescan the
resulting build and recheck the release policy.

### Refresh an expired assessment

For a separate trusted scan with `--mitigations`, `review_by` includes the
entire UTC day. A saved brief is a snapshot. If an active assessment expires
after the scan, including during rendering, brief generation exits 4 and
leaves the original reports intact. Comparing pinned jobs also rechecks
the assessment at confirmation. Stale evidence yields `observation_unverified`
and exit 3. Preserve the affected run and leave the release blocked.

An assessment applies to the exact versioned PURL and advisory. For example,
one parent may install `leaf@2.0.0` with a temporary no-fix assessment while
another installs `leaf@1.2.0` with a candidate at `1.3.0` for the same advisory.
After expiry, a fresh scan routes the first copy to `check_upstream` and
keeps `verify_update` for the second. The candidate still needs testing.
The brief omits the owner, reference, review date and policy details.

Recheck the advisory and test the temporary control before renewing its
record. Rerun the trusted scan in a new output directory with the reviewed
policy and current evidence. Check the project's `open-risks.json` against
`plan.json` before using the fresh brief. An unchanged expired record shows
`mitigation_status: expired` and `review_expired_mitigation`. Its previous
no-fix assessment no longer applies. Verify any candidate independently.

## Add a dependency preview to the job

To enable local previews from the first run, start with these commands
in the project root. Inspect the generated YAML before writing it.

```bash
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" --ai-preview
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" --ai-preview --write
```

Review and commit both files together.

1. `.gitlab-ci.yml` is the parent you maintain. Add the
   [local include and release dependency](#add-to-an-existing-pipeline)
   to its existing configuration. Keep any custom stages and other includes.
2. `depreach.gitlab-ci.yml` is the generated job. It uses the same pinned
   image and scan policy. No AI credentials or extra pipeline variables
   are needed. For a new pipeline without a parent, the same commands
   create a single `.gitlab-ci.yml` instead.

The option implies `--ai-scope dependencies`. Spelling that scope out
is equivalent. The plain GitLab profile rejects `--ai-preview`.
For GitLab, select dependency scope only with a preview or an explicit
[protected push review](#request-optional-advice-on-a-protected-push).
Reachability review, automatic repairs and draft delivery are unavailable
in the generated job.

After a completed scan and required brief, the isolated CLI runs
`depreach explain` with `--scope dependencies --provider deepseek`,
`--model synthetic-offline-preview` and `--dry-run`. The label is a
placeholder. The CLI constructs payloads locally. No inference takes
place and no model verdict is produced. The scan's advisory source
still has its own network requirements.

In the same job directory, open `deepseek-preview.html` for the
evidence and `deepseek-preview.json` for exact request bodies.
An empty list of entries means there is no request to inspect. Check
coverage and omissions before drawing conclusions. Treat both files
as private, alongside the underlying report. The regular job log
contains no request body.

The preview runs for scan codes 0, 1 and 3, including a policy block.
Other scan codes or a failed required brief skip it. If preview
generation fails, input evidence is inconsistent or an output already
exists, the job reports that the preview is unavailable. The original
report, brief and gate remain authoritative. Ignore any pre-existing
preview files in that case. To opt out, regenerate the YAML without
`--ai-preview` or `--ai-scope`, retaining the same policy and source
options. Compare the printed job with the committed job and apply the
reviewed change. Repeating `--write` does not replace the include.

## Request optional advice on a protected push

Start with the [offline preview](#add-a-dependency-preview-to-the-job).
If your organization permits sending that dependency evidence, generate
the job with one provider and a non-secret model identifier. Replace
`--ai-preview` with the following options. Keep your existing scan policy.

```bash
depreach init . --platform gitlab --sca --image "$DEPREACH_IMAGE" \
  --ai-review --ai-provider deepseek --ai-model "$DEPREACH_MODEL"
```

Choose `deepseek`, `openai` or `claude`. Inspect the generated job before
writing it. The model identifier is visible in the pipeline configuration.
Never put a credential in an argument or in the repository.

Use trusted CI configuration and an isolated runner. Have the trusted host
supply `DEPREACH_AI_REVIEW_PROJECT_ID` (the expected numeric project ID)
and a masked `DEPREACH_AI_KEY` only for protected pushes to the default
branch. Keep secrets out of merge request, fork, tag and manual pipelines.
Disable debug and service tracing. Runtime variables alone cannot prove
who started a pipeline. If the host cannot isolate credentials, keep
the offline preview.

The job checks the push context after the required brief succeeds. It
can send one dependency review request with at most 12,000 input characters
and 500 reserved output tokens. It does not send source code or ask the
model to decide reachability. A provider may charge for the request.
Treat `ai-review.json` and `ai-review.html` in the job directory as
private advisory output. Missing credentials, an invalid reply or a
timeout can leave advice unavailable. The scan exit code still governs
the job. Remove the review options to disable the step.

### Prioritize one finding for AI review

By default, the job reviews the first finding in report order. To review
the finding behind the first installation in the validated brief, add
`--ai-prioritize-brief` to the same generation command.

Enable priority review only with a
matching CLI and runner image. The isolated brief step supplies the digest
directly to the trusted review. The review validates the summary, ranking
and installation against this job's reports. Critical severity comes first,
followed by static path evidence, containment, severity level and optional
[application hints](#inspect-application-calls-in-the-job). Report order breaks remaining ties.
With `--application-calls`, the producer's digest binds the local hints
without sending source to the reviewer. Missing or inconsistent evidence
withholds priority advice. There is no fallback to another finding or retry
after a failed request. The scan exit and policy remain in force.

To compare both modes offline from a development checkout, use the
authored fixtures and simulated provider transport.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_sca.py -k "gitlab_review_defaults or gitlab_priority_review"
```

In the two-finding example, project 1 has a low-severity finding followed
by a critical advisory on the same package version with a reviewed static
path and no approved patch. The default reviews finding 1. Priority mode
reviews finding 2. Neither establishes runtime exposure.

The two-service example uses 68 findings with 102 installation references.
The brief shows 100 references and omits two. The priority request covers
project 2, finding 34, with two references. Project 1's critical finding
for the same advisory and package remains unreviewed. A successful response
leaves 67 findings and 100 references outside that request. A timeout
leaves all 68 findings without usable advice. Use the complete local
reports to account for every critical copy, including omitted entries.

## Check proposed files offline

A trusted repair host can check a separate, disposable candidate after
isolated baseline and update tests. The generated scan job does not
perform the update. Use a single root npm project with `package-lock.json`
or pinned Python `requirements.txt`. Supply distinct absolute directories
for the repair report, original checkout and candidate. Obtain the
original revision and repair evidence SHA-256 from an independent approval.
Verify the actual checkout revision separately. Keep all three directories
immutable until the command exits. File checks cannot give an atomic
snapshot. Capture stdout and stderr separately. Keep the final newline
when comparing the output with independently approved bytes.

```bash
python -I -B -m scripts.gitlab_sca --draft-prerequisites "$REPORT" \
  --checkout "$ROOT" --checkout-revision "$SHA" \
  --approved-revision "$APPROVED_SHA" --approved-evidence-sha256 "$DIGEST" \
  --candidate-directory "$CANDIDATE"
```

Without the last option, `checklist_only` reports binding, scope, inputs,
comparison and rescan. With it, `candidate_check_only` also reports
`candidate_files`. A value of `matched` covers the proposed lock or pins
and the associated declaration where applicable. Verify branch identity,
other files and write permissions separately. An unknown or failed check
requires investigation. Exit 0 means the command printed a result, even
if checks failed. Exit 4 means the checklist was unavailable. Neither
mode writes files, creates a merge request or changes the scan gate.

For npm, one version can occupy several lockfile locations. Each affected
copy needs a resolved installation path. The repair check uses the declared
dependency name (including aliases) to verify which installation each
parent selects. A missing copy, swapped parents or a path left unknown
by a traversal limit leaves all checks `unknown`, even when
the saved comparison and rescan report success.

## Preview a DeepSeek request locally

Use an intact read-only report with inventory findings. Set
`DEPREACH_REPORT` to its absolute directory and `DEPREACH_MODEL` to a
model identifier you choose. In a separate trusted directory, choose a
new output file outside the report.

```bash
depreach explain "$DEPREACH_REPORT" --scope dependencies \
  --provider deepseek --model "$DEPREACH_MODEL" --dry-run \
  --output deepseek-preview.json
```

This constructs request bodies locally without a key, a network call or
a model response. Review the saved JSON before considering any external
use. Live advice requires a separate opt-in. See
[dependency evidence and exclusions](AI_REVIEW.md#review-dependency-paths).
An explanation command succeeding does not clear a blocked release.

### What the operator can see

- The original job artifacts are sensitive. They can identify manifests,
  package names, versions, dependency paths and advisories. The local
  `sca-brief.json` includes component references, package URLs, advisory
  IDs, severity, project and finding positions and suggested actions.
  The Markdown brief summarizes counts and guidance.
- The dry-run terminal message reports preview status and entry count.
  The separate JSON file records the chosen model and provider, scan
  exit code, scope, advisory and preview flags, input size, reserved
  output budget, omissions and numeric project and finding positions.
  Each entry includes the proposed request body with instructions,
  model, JSON response format, token limit and dependency evidence.
- The evidence contains counts of affected instances and direct,
  transitive or unknown paths, maximum depth, alternate parent presence,
  fix hint counts, inventory and lookup completeness, and unverified
  runtime and fix flags. Package names, versions, source, paths and
  advisory IDs stay out of these requests. The model identifier is
  visible, so use a non-sensitive identifier.

The standalone command rejects a missing required SBOM with exit 4 before
request construction. An intact report can yield a preview even after
the scan blocked a release. The original reports and policy stay intact.
