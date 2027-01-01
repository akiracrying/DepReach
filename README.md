<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/akiracrying/DepReach/main/docs/brand/depreach-crown-dark.svg">
    <img src="https://raw.githubusercontent.com/akiracrying/DepReach/main/docs/brand/depreach-crown.svg" width="300" alt="DepReach">
  </picture>
</p>

**DepReach** finds vulnerable dependencies, shows which packages pulled them in,
and traces application calls where supported. If two packages install the same
vulnerable version, you can see which copy still needs a fix.

[Documentation](https://github.com/akiracrying/DepReach/tree/main/docs) · [Supported ecosystems](https://github.com/akiracrying/DepReach/blob/main/docs/CAPABILITIES.md) · [GitLab](https://github.com/akiracrying/DepReach/blob/main/docs/GITLAB.md#preview-your-first-gitlab-job) · [PyPI](https://pypi.org/project/depreach/) · [npm via GitHub Releases](https://github.com/akiracrying/DepReach/blob/main/docs/NPM_CLI.md) · [MIT](https://github.com/akiracrying/DepReach/blob/main/LICENSE)

## Set up GitHub Actions with a coding agent

Paste this into your agent in a trusted checkout of your application.

```text
Add DepReach to this repository. Install depreach from PyPI in a separate
Python 3.10+ environment. Run depreach init . --sca to preview the workflows.
If DepReach workflows already exist, stop and compare them with the preview.
Otherwise run depreach init . --sca --write. Show me the diff, explain write
permissions and flag any release job that can publish without this check.
Leave secrets and repository settings alone.
```

## Set up GitHub Actions manually

From your application root, use a separate Python 3.10+ environment.
Preview the workflows, then use `--write` to create them.

```bash
python -m pip install --upgrade depreach
depreach init . --sca
depreach init . --sca --write
```

Review and commit the files in `.github/workflows/`.

- **`depreach-sca.yml`** runs a read-only check on pull requests. Critical
  findings fail it by default. [Make publishing depend on the check](https://github.com/akiracrying/DepReach/blob/main/docs/AUTOPILOT.md#block-a-release) to block releases.
- **`depreach-maintenance.yml`** runs daily or manually on the default branch.
  On supported projects it can download dependencies, test updates and open
  draft PRs. Commit only the first file for read-only checks.

Open `sca-brief.html` in the scan artifact. Share `sca-brief.json` only with
a trusted agent because it can contain file paths and symbols. No AI key is
required. [Live AI review](https://github.com/akiracrying/DepReach/blob/main/docs/AUTOPILOT.md#optional-automation) is optional.

## Run locally without CI

From your application root, use Python 3.10+ and the same Critical threshold.

```bash
python -m pip install --upgrade depreach
depreach ci . --fail-on critical
```

Open `.depreach-ci/<run-id>/index.html`. Scans may download advisory
data. For a [fully offline example](https://github.com/akiracrying/DepReach/blob/main/docs/START.md#try-an-offline-example),
run `depreach demo --extended -o .depreach-ci/demo` and open
`.depreach-ci/demo/index.html`.
