# Check GitLab SCA setup locally

Run from the DepReach source checkout with its Python environment active.
Set `APP` to a trusted local checkout and `DEPREACH_IMAGE` to the approved
Linux image reference pinned by manifest digest. Follow the
[runner and image guide](GITLAB.md#prepare-a-trusted-runner). Use an isolated
runner, protect pipeline configuration and keep release credentials out of
untrusted merge requests. Local checks neither pull images nor contact GitLab.

## Preview and check

```bash
depreach init "$APP" --platform gitlab --sca --image "$DEPREACH_IMAGE" --include-tags
depreach init "$APP" --platform gitlab --sca --image "$DEPREACH_IMAGE" --include-tags --gitlab-preflight
```

The first command prints a preview. The second reads the two job files without
writing. A new project returns 3 until configured. After reviewing the preview,
use the existing [init creation instructions](GITLAB.md#start-a-new-pipeline).
Only the separate creation step writes a file. Never combine preflight with
`--write`. Without a parent, init creates a standalone test-stage scan.

With an existing parent, init creates only `depreach.gitlab-ci.yml`. Merge one
local include into the parent and keep a regular stage job without conditional
rules. Without tag pushes, the documented combination of default-branch
release and merge-request/web verification jobs also qualifies. Either job
alone leaves the pipeline unverified. Contexts
describe local scan rules. Verify actual job selection in GitLab. For a rehearsal,
the following parent uses only echo commands. Preserve all required checks
when adding explicit needs, since jobs can start before earlier stages finish.

```yaml
include:
  - local: depreach.gitlab-ci.yml
build:
  script: echo ready
publish:
  stage: deploy
  script: echo release
  needs: [build, depreach-sca]
```

```bash
python -B -m scripts.gitlab_preflight_cli "$APP" --image "$DEPREACH_IMAGE" --include-tags --publish-job publish --json
```

Expect `local_match`, `gate: mandatory` and `hosted: unverified`. This checks
an immediate dependency only. Optional needs, nonblocking thresholds and
unsupported overrides cannot establish a release gate. To compare against
another checkout, append `--compare "$BASE_APP"`. Review any example locally.
Preflight never patches a parent or runs its jobs.

## First pipeline

Commit the reviewed files through your normal review process. Check merged
configuration, permissions, workflow rules and runner availability in GitLab.
The scan selects merge requests, web runs and the default branch. A web run on
a tag differs from a tag push, which needs `--include-tags`. These rules
describe the scan only. Jobs without rules may be absent from merge requests.
For an MR verification job and default-branch-only release, use the
[existing pipeline example](GITLAB.md#add-to-an-existing-pipeline).
A pipeline with only .pre or .post jobs may never start.

After the first run, inspect the `depreach-sca` job status and its
`.depreach-ci/$CI_JOB_ID/summary.json` artifact. Confirm the publish job
actually waited for a successful scan. An artifact alone cannot prove that
publication was blocked.

## Interpretation

JSON version 1 reports local checks separately. Exit 0 means a local match,
2 invalid arguments, 3 setup or review required and 4 unavailable or unsafe
inputs. These are independent of scanner policy. Match the exact generated
profile, including tag selection, source and threshold. The checker reads at
most 256 KiB per file, accepts one direct local include and a small YAML subset.
It does not evaluate arbitrary rules, remote includes, inherited templates,
anchors or duplicate keys. Format changes can require a new review.
