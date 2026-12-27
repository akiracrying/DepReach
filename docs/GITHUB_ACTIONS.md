# Scan dependencies in GitHub Actions

Use the development CLI in a separate read-only CI step. Run it from
a trusted installation against a clean checkout. DepReach reads YAML
without starting a runner, evaluating expressions, downloading actions,
resolving tags or following local references.

## Inspect declarations

```sh
depreach ci checkout --github-actions --offline -o reports/action-refs
```

This command needs no database, GitHub token or network. Open
`reports/action-refs/index.html` to see every file and expand its action
references. Without approved versions, the expected exit code is **3**
(incomplete). The JSON report preserves the full list and line numbers.

The scan selects `.github/workflows/*.yml` and `.github/workflows/*.yaml`
at the checkout root and `action.yml` or `action.yaml` metadata files
in the scanned directories. Ordinary dependency scans keep their existing
input selection. Each file has an independent set of direct declarations.

| Declaration | What the report can establish |
| --- | --- |
| Job step with `uses: example/tool/setup@<commit>` | Repository, subpath and full commit |
| Job with `uses: example/tool/.github/workflows/build.yml@<commit>` | Reusable workflow path at the specified commit |
| Composite action with a step that uses another action | A reference in the composite definition |
| Tag, branch or abbreviated commit | A mutable reference with no verified release |
| Local reference, Docker image or unsupported expression | A visible gap with no package lookup |

A reusable workflow listed in two files is a declaration in each. A local
action can have its own entry without a verified route from a caller.
An anchored block used twice contributes two occurrences with the original
`uses` key's line. `run` scripts, arguments and secrets are excluded from
the inventory. Treat the results as private. File and repository names,
subpaths and commit IDs can identify internal projects.

## Match independently approved releases

Suppose a step pins a public action at the following illustrative commit.

```yaml
on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: example/tool/setup@eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
      - uses: example/tool@v1.2.3
```

Have a trusted reviewer verify the public repository, the exact commit
for the release and its published version. Store the mapping **outside**
the checkout and the report directory. Keep it independent of the pull
request. Never copy a nearby version comment into this file as proof.

```json
{
  "schema": 1,
  "releases": [
    {
      "repository": "example/tool",
      "commit": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      "version": "1.2.3"
    }
  ]
}
```

Use a lowercase owner and repository, a nonzero lowercase 40-digit
hexadecimal commit and a three-part numeric version. Each part allows
up to nine digits without leading zeroes. The mapping is one-to-one
within each repository. Conflicting rows and duplicates fail validation.
The second example step remains mutable even with this mapping.

```sh
depreach ci checkout --github-actions --actions-releases approvals.json \
  --offline --advisories advisories.json --fail-on any -o reports/action-scan
depreach watch reports/action-scan --offline --advisories refreshed.json \
  -o reports/action-watch
```

A local [OSV snapshot](CI.md) can list the `GitHub Actions` ecosystem
with `example/tool` as its package name, following the
[OSV ecosystem definition](https://ossf.github.io/osv-schema/).
For an explicit network lookup, replace `--offline --advisories advisories.json`
with `--source osv`. Only approved names and versions are eligible.
VDB lookup is unavailable for this profile.

The [GitHub PURL](https://github.com/package-url/purl-spec/blob/main/types/github-definition.json)
for the first declaration is `pkg:github/example/tool@1.2.3`. The
subpath and commit stay on its component. OSV matching compares whole
repository releases. Versions and supported `SEMVER` and `ECOSYSTEM`
boundaries accept an optional lowercase `v`. Git intervals, partial
versions and conflicting package identities leave lookup issues. A
server match within the correct repository can remain visible when a
local comparison is inconclusive.

## Read the result

- `summary.json` binds the file selection and holds each project's
  `actions_inventory`. Only approved occurrences become SBOM components.
  Repeated uses keep distinct references and share the advisory lookup.
- `findings.json` records each matching occurrence under
  `dependency_paths[].github_action`. SARIF includes the first 100
  distinct source lines per result in ascending order. HTML previews up
  to 50 declarations per file. Consult JSON for the complete selection.
- A match can trigger exit **1** under `--fail-on any`. Unverified
  execution keeps coverage partial. With `--require-complete` this
  gives exit **3**. An invalid approval, malformed document or changed
  selection fails the scan with exit **4**.
- A recheck validates the saved mapping and paths without reading the
  checkout again. Protect the original artifact. Consistent checksums
  cannot establish who supplied the report or approved the releases.

A declared dependency cannot show whether a job ran, a condition passed
or an affected function was called. Inventory reachability remains
`unsupported` with `is_reachable: null`. Remote dependency trees,
container images, self-hosted registries and automatic edits are outside
this profile.

## Bounds

Use a clean checkout with at most 250,000 directory entries, 500 selected
files, 1 MiB per file, 16 MiB total and 10,000 declarations. The usual
repository exclusions and depth limit apply. Each YAML document allows
1,000 references, 50,000 expanded nodes, depth 40 and 2 MiB of expanded
scalar data. Only aliases to completed values are accepted. Multiple
documents, explicit tags, cycles, merge keys and duplicate mapping keys
are rejected. A release approval permits up to 10,000 rows and 4 MiB.
