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

## GitHub Actions

After the implementation is merged, replace `REVIEWED_COMMIT_SHA` with a
reviewed full commit containing [action.yml](../action.yml). The example
uses a hosted Linux runner and requires read access only.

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
      - uses: akiracrying/DepReach@REVIEWED_COMMIT_SHA
```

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
checkout and supply both comparison inputs to the DepReach step.

```yaml
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: .depreach-base
          persist-credentials: false
      - uses: akiracrying/DepReach@REVIEWED_COMMIT_SHA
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

Use an internally approved Linux image containing the wheel and the
`depreach` entry point. Pin the image by digest. This example assumes that
the runner provides `DEPREACH_IMAGE` and that the job has no deploy secrets.

```yaml
dependency-review:
  image: $DEPREACH_IMAGE
  script:
    - depreach ci "$CI_PROJECT_DIR" --output "$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID" --fail-on high
  artifacts:
    when: always
    paths:
      - .depreach-ci/
    expire_in: 7 days
```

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
| `pnpm-lock.yaml` v9 | Importers, versioned snapshots, peer contexts and recorded edges |
| `yarn.lock` | [Classic](https://classic.yarnpkg.com/en/docs/yarn-lock/) and modern Yarn resolutions. A sibling `package.json` helps establish direct dependencies. Local sources and unresolved peers leave gaps |
| `Cargo.lock`, `composer.lock`, `Gemfile.lock` | Recorded Rust, PHP and Ruby versions and available edges |
| `go.mod` | Versioned module declarations. `go.sum` alone does not select versions |
| `packages.lock.json`, `gradle.lockfile` | NuGet and Maven package identities where recorded |
| `pom.xml` | Maven declarations including simple local properties and managed versions. Parent inheritance, mediation and imported BOMs can change the resolved set |
| `packages.config`, `*.csproj`, `*.fsproj`, `*.vbproj` | NuGet declarations. Project references require a single exact version such as `[1.2.3]`. A sibling NuGet lock takes precedence over project files |
| `sbom.json`, `bom.json`, `cyclonedx.json`, `*.cdx.json`, `*.cyclonedx.json` | Imported CycloneDX JSON with versioned package URLs |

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
`--pip-inspect FILE` option accepts a saved report for sanitized export.

## Data providers

| Option | Data boundary |
|---|---|
| Default or `--source vdb` | Uses the local AppThreat VDB, refreshing the database as needed. Failed refresh with usable data is a coverage gap |
| `--offline` | No refresh or live package lookups. The local VDB must be usable unless a snapshot is supplied |
| `--advisories FILE` | One [OSV record](https://ossf.github.io/osv-schema/), an array of records or a complete `{"vulns":[...]}` response. A snapshot only covers data supplied by its producer |
| `--source osv` | Sends package ecosystems, names and versions to the [OSV query API](https://google.github.io/osv.dev/post-v1-query/). Multiple pending lookups use [querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) with up to 100 queries per request. Details are checked against the returned IDs and modification times |
| `--releases FILE` or `--allow-pypi` | A local document or array of [PyPI version responses](https://docs.pypi.org/api/json/), or permission to look up package names and versions online |
| `--npm-releases FILE` or `--allow-npm` | A local document or array of [npm version responses](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md), or permission to query the public npm registry |

Use trusted snapshots outside the checkout. Do not select provider files from
an incoming PR. Live OSV and registry calls can disclose private package
names. No project source or model prompt is required. OSV aliases are grouped
per package and installed version. A withdrawn record in a local snapshot
is skipped. A live response that unexpectedly references one blocks
updates. The same scan reuses results across projects and both sides of
a comparison. Partial batch failures keep confirmed matches in the report
and return an error. Explicit
versions and supported ranges are checked separately. Unsupported ordering,
inconsistent aliases and missing package identities produce gaps. An empty
test dataset cannot establish that dependencies are safe.

## Policies and artifacts

`--fail-on never` is the default observation mode. Choose `any`, `high` or
`critical` to fail on matching findings. Unknown severity counts towards
`any`. `--require-complete` rejects gaps, including the unverified closure
of a flat requirements list. `--base-root PATH --new-only` limits the
severity gate to new matches. Gaps that prevent that comparison fail closed.
New installation locations for an existing npm finding also trigger this
gate. The diff counts them separately per installation and advisory, so an
additional copy does not inflate the number of new advisories.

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

## Recheck without a checkout

```bash
depreach watch retained/scan -o retained/recheck --offline --advisories trusted/osv-new.json
depreach watch retained/recheck -o retained/later --offline --advisories trusted/osv-new.json \
  --releases trusted/pypi.json --npm-releases trusted/npm.json
```

Keep the entire previous run together. Watch verifies its SBOM digests,
component references and finding identities, then rechecks the recorded
versions. A hash binds artifacts within a run. Authenticate and protect the
artifact store separately. Watch cannot infer new deployments or local edits.
Read `watch.json` for deduplicated events, including new advisories, changed
fix hints and previous risks no longer confirmed by a provider. The latter
remain open. Pass release data explicitly to check candidate availability.
The `release_metadata_available` event prompts a fresh checkout scan. It
does not establish that the current project can accept the candidate.
Re-run `ci` on a fresh checkout before changing any files. No scheduled tasks
or outgoing notifications are created by this command.
