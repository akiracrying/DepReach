# DepReach

**DepReach** is a Software Composition Analysis (SCA) tool. It scans dependency versions and records how packages enter a project. Its Python analyzer also maps fix patches to functions and supported literal data in versioned sources and reports possible static call paths from your application.

A path to a **patch-associated function** helps prioritize review. Exploitability still depends on runtime conditions. Missing source, unmatched patches and unresolved dynamic calls can leave the result **unknown**. See the [analysis contract and limitations](docs/PYTHON_REACHABILITY.md).

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://pypi.org/project/depreach/)

## CI and verified updates

For a single reusable GitHub check, install the current release in a separate
Python environment. A [direct npm install](docs/NPM_CLI.md#install-from-a-github-release)
or [tested preview](docs/START.md#install-the-tested-preview) also works.
Run setup in a trusted application checkout.

```bash
python -m pip install --upgrade depreach
depreach init . --sca
depreach init . --sca --write
```

Review the two generated files. The read-only `depreach-sca` job checks the
full inventory and blocks Critical findings by default. It produces an
action list for developers and coding agents without an AI key. Open
`sca-brief.html` to see [application calls](docs/AUTOPILOT.md#automatic-application-calls)
with file and line numbers for supported Python and npm projects. Trusted
daily maintenance can open tested draft updates on supported projects.
[Connect the check to publishing](docs/AUTOPILOT.md#block-a-release)
and configure optional AI or reviewed calls in the [Autopilot guide](docs/AUTOPILOT.md).

Compare [supported inputs and features](docs/CAPABILITIES.md) and
[reproduce the offline controls](docs/ADAPTER_CHECKS.md). In a development
installation, run `depreach capabilities --calls` for a short list or
`depreach capabilities --format html -o capabilities.html` for a searchable
offline guide. Neither command scans a checkout.

[Linux quick start](docs/START.md) · [0.3.1 release notes](docs/releases/v0.3.1.md) · [Product roadmap](docs/ROADMAP.md) · [Engineering backlog](docs/BACKLOG.md)

Generated GitHub Actions workflows run on Ubuntu. Start with the
[tested wheel or private npm preview](docs/PREVIEW.md) from a successful
run for a reviewed commit. In a trusted application checkout, preview a
read-only PR check with `depreach init . --new-only --fail-on high`.
Manual runs check the entire inventory. To add monitoring and eligible
update drafts, preview [autopilot](docs/START.md#choose-a-github-workflow)
instead. Review the YAML before adding `--write`.

For a single pinned Python or npm project with reviewed source archives,
preview [automatic entry point discovery](docs/CI.md#discover-a-call-entry-point)
with `depreach init . --reachability --ai-preview --ai-scope reachability`.
The read-only job verifies a [sealed build artifact](docs/CI.md#seal-a-review-artifact)
and reports static paths and optional test observations. The preview uses
no model or key.

For a Node 24 app that runs TypeScript directly, [trace a typed entry to
a reviewed npm function](docs/NPM.md#typescript-entries-under-node-24)
with `--npm-typescript node24-strip --npm-entry-file main.cts`. The report
points back to the original source lines. A [trusted build marker](docs/CI.md#select-a-typescript-entry-in-a-trusted-build)
enables the same profile in the generated Ubuntu job.

For development, install this trusted checkout in a separate environment
with `python -m pip install .`. Source installs require a reviewed
`--action-sha` for GitHub workflow generation.
For disconnected runners, prepare an [offline installation](docs/OFFLINE.md)
or [transfer one verified ZIP](docs/OFFLINE.md#transfer-one-zip). Use
`--all-parsers` to include JavaScript, TypeScript, PHP, Ruby and Rust grammars.
The [local npm launcher](docs/NPM_CLI.md) can use that same environment.
Try the complete offline example first, or scan a checkout directly.

```bash
depreach demo --extended --ai-preview --output .depreach-ci/demo
depreach ci /path/to/checkout --output .depreach-ci/run-1
depreach watch .depreach-ci/run-1 --output .depreach-ci/recheck-1
```

Use a new folder for each run. DepReach excludes `.depreach-ci` from
discovery so that the demo lockfiles and SBOMs stay out of subsequent scans.
Open `.depreach-ci/demo/index.html` for a walkthrough. Compare the synthetic
Python, npm and Go projects before and after the updates. Recheck a saved
SBOM, inspect a [Rust lock update](docs/AUTOFIX.md#cargo-lock-updates) and
preview a [Python API change](docs/AUTOFIX.md#python-api-migrations).
The fourth scenario proposes disabling document previews while the
application waits for an upstream fix.
The [fleet overview](docs/CI.md#compare-saved-reports-across-services) combines
four service reports. Open `.depreach-ci/demo/fleet/index.html` to see where each
affected version occurs and which inventories need a fresh scan.
Open `dependency-review.html` inside the demo folder to see the evidence
behind two transitive npm copies, one direct Go dependency and one Python
pin of unknown origin. `--ai-preview` adds these example requests from
the original scan. The demo runs offline without application execution,
model credentials or any requests to a model.
Ordinary `depreach demo` keeps the original three-project example.

Use [`depreach doctor .`](docs/CI.md#check-local-readiness) to check a local
advisory source, supported inputs and the suggested test profile without a
network connection. For Python, pair `requirements.in` with exact pins and
[PyPI release metadata](docs/AUTOFIX.md#trace-python-pins) to identify
the direct dependency behind a vulnerable package.
For Go, scan [the package list from a build](docs/CI.md#go-package-imports)
to see which imports lead to an affected module version. If OSV names
specific packages, the report highlights matching import paths and
keeps unverified call and platform conditions visible. With the development CLI,
[trace calls from a selected Go main](docs/GO_CALLS.md) to a reviewed function
or concrete method. The scanner reads the approved capture offline. With a trusted
local module proxy and download receipts, [prepare and test a Go update](docs/AUTOFIX.md#update-one-go-requirement)
to a direct or indirect requirement. The built-in
[`--verify-go` profile](docs/AUTOFIX.md#built-in-go-checks) checks module
selection and compares passing test suites in two offline containers.
For JVM and .NET projects, keep [Maven and NuGet exports](docs/CI.md#maven-and-nuget-build-exports)
from a trusted build in the scan directory. Follow the dependency path to
the affected version and see its Maven scope or .NET target.
For Gradle, [trace the selected runtime classpath](docs/GRADLE_BUILD.md)
and distinguish transitive version changes from test-only dependencies.
Use the [Gradle JVM review](docs/JVM_CALLS.md#use-a-gradle-runtime-classpath)
to check an exact method on the approved JARs in classpath order.
With a selected classpath, [trace Java, Kotlin and Scala bytecode](docs/JVM_CALLS.md)
to a reviewed method descriptor. Inspect synthetic methods, bridges and
default argument helpers alongside overloads and unresolved dispatch.
For [compiled Clojure](docs/JVM_CALLS.md#compiled-clojure), compare direct
links through `invokeStatic` with unresolved function calls and namespace loads.
For [Groovy](docs/JVM_CALLS.md#compiled-groovy), inspect the exact overload
selected by static compilation and see where dynamic dispatch interrupts a path.
For a selected NuGet target, [review managed calls](docs/DOTNET_CALLS.md)
from the compiled entry method of a C#, F# or Visual Basic application.
For Rust, [compare Cargo's selection](docs/CARGO_BUILD.md) with the full
lockfile and see renamed crates, feature lists and build or test paths.
With approved source and per-crate compiler features, [trace Rust calls](docs/RUST_CALLS.md)
from `main` to an advisory-specific function.
For Composer applications, [trace PHP static calls](docs/PHP_CALLS.md)
through PSR-4 classes tied to reviewed package revisions.
In a separate trusted job, [check a Composer patch](docs/AUTOFIX.md#composer-patch-updates)
against all parents and compare the original and updated projects in isolation.
For Bundler projects, [trace Ruby singleton methods](docs/RUBY_CALLS.md)
across approved versions on the pure Ruby platform.
You can also [verify a Bundler patch](docs/AUTOFIX.md#bundler-patch-updates)
against approved gem archives, every parent and an isolated RubyGems resolver.
For Dart applications, [check a Pub patch](docs/AUTOFIX.md#dart-pub-patch-updates)
against approved pub.dev archives. Every parent must accept the change
and both project snapshots must pass before applying it.
For [Yarn Classic](docs/AUTOFIX.md#yarn-classic-patch-updates), check a direct
or transitive patch against every selector with an approved archive set,
two frozen offline installs of anonymous metadata and isolated project tests.

When no fix exists, record a [time-limited mitigation](docs/AUTOFIX.md#when-there-is-no-verified-update).
A separate run can [test and disable one approved feature flag](docs/AUTOFIX.md#disable-one-reviewed-feature-flag).
The finding stays open for rechecks. Configure a [watch policy](docs/CI.md#stop-ci-on-a-change)
to stop CI on a newly available candidate or an overdue mitigation.
The [watch Action](docs/CI.md#watch-in-github-actions) rechecks a saved report
without a project checkout. It uploads the next snapshot even when an event stops the job.
When the original OSV JSON is available, the CLI can
[replay it before a recheck](docs/CI.md#recheck-without-a-checkout) with `--previous-advisories`.
Generate a [separate monitor](docs/CI.md#generate-a-monitor) with
`depreach init . --watch new_advisory --daily`. It collects a new inventory
on the first run of each revision and then reuses that revision's report.
When a fix is pending, the monitor can also [track a review date and newly published release metadata](docs/CI.md#follow-up-when-there-is-no-verified-update).

With a base checkout, review [npm and pnpm supply chain changes](docs/CI.md#review-npm-lock-changes-before-a-cve)
even when no advisory matches. A new npm install script flag, a changed
source declaration or different integrity for the same release can stop
the pull request check. A shared version in pnpm v9 produces one signal
even when several workspace packages use it.

The [CI command and GitHub Action](docs/CI.md) discover multiple projects,
export CycloneDX, JSON and SARIF, and support base versus head comparison.
Provide SPDX or CycloneDX from a build, and optionally
[prioritize findings with KEV and EPSS](docs/CI.md#prioritize-findings-with-kev-and-epss).
Keep the original feeds to [verify saved scores and KEV decisions](docs/CI.md#verify-saved-kev-and-epss-evidence)
before a daily recheck or a fleet review.
Use [`depreach init`](docs/CI.md#generate-a-pipeline) to generate a pinned
GitHub or GitLab pipeline. With a trusted build that bundles its Action
revision, [preview the complete GitHub setup](docs/CI.md#start-with-one-command)
in a trusted checkout. This includes read-only checks on pull requests,
daily monitoring and, for supported projects, verified update drafts.

```bash
depreach init . --autopilot
```

For one Go module with tests and **only public dependencies**, use
`depreach init . --autopilot --allow-go` to include [Go update drafts](docs/CI.md#go-update-drafts).
This allows the update job to send module names and versions to the public
Go proxy and checksum service. Omit the flag for a read-only Go scan.

For a source checkout or an unstamped package, add
`--action-sha "$DEPREACH_ACTION_SHA"` with the full SHA of a reviewed
DepReach commit available on GitHub. Review the YAML before adding
`--write`. The draft job enables registry
downloads, isolated tests and write permissions. For [independent services](docs/CI.md#independent-services-in-one-repository),
the generator keeps one repository scan and creates separate draft jobs
for up to eight Python, npm or pnpm projects. For a single-project
[pnpm v9 lock](docs/AUTOFIX.md#frozen-pnpm-installs-in-the-node-checker), the job also downloads
the pinned pnpm CLI from the npm registry and tests both frozen installs.
With multiple services, open the `depreach-fleet-…` artifact to see findings,
test outcomes and missing reports together. The same dashboard can include
independent read-only Maven, Go, Rust, PHP, Ruby, .NET and
[Bun](docs/CI.md#bun-dependency-paths) services.
With two to eight of these services alone, `--autopilot` generates a
read-only overview. Its daily monitor also flags new, changed and withdrawn
fix hints so you can revisit a risk even when the checkout has not changed.
Add [`--ai-preview --ai-scope dependencies`](docs/AI_REVIEW.md#review-dependency-paths)
to preview a review of direct, transitive and unknown paths without sending
anything to a model.
Ambiguous layouts keep only
the read-only workflows. The command does not activate a schedule or open a PR.

The default advisory source uses a local VDB database. Add `--source osv`
to send package names, ecosystems and versions to OSV during scans and
rechecks, including PRs. With this choice the monitor also flags a known
advisory that now names an [import in a saved Go build](docs/CI.md#go-package-imports).

Already have a trusted scheduled job for a single Python or Node project?
Use [the Action's `autofix` input](docs/CI.md#choose-a-checker-at-run-time)
to detect its package manager and tests on each run. With an explicit
GitHub token the job can open a draft after isolated checks. Pull requests
stay read-only. The CLI can also prepare [Maven patch updates](docs/AUTOFIX.md#maven-patch-updates-from-a-local-repository)
and [offline NuGet updates](docs/AUTOFIX.md#nuget-patch-updates-for-net-8)
from approved local artifacts.

Add `--ai-preview` to include an [offline explanation preview](docs/AI_REVIEW.md#explanations-in-github-actions)
in the job artifact. Open `ai-review.html` to see the evidence, then
review the exact request bodies in `ai-review.json`. Live review needs
a separate credential and an explicit choice of model.

Add a saved `pip-inspect.json` or use
`depreach inventory` when declared ranges omit installed Python versions.
Use [AutoFix](docs/AUTOFIX.md#verified-proposals) to evaluate Python pin and
npm leaf or parent updates, rescan proposed versions and optionally test both copies
in a local container. Use the [built-in Python checks](docs/AUTOFIX.md#built-in-python-checks)
or [Node.js checks](docs/AUTOFIX.md#built-in-nodejs-checks) to compare
the same unittest, pytest or node:test suite before and after the change.
For [hashed Python requirements](docs/AUTOFIX.md#update-a-python-pin-and-its-wheel-hash),
the version and SHA-256 change together after both sets of wheels pass verification.
Draft PR delivery needs a separate trusted workflow.
These commands require DepReach 0.3.0 or a matching development build.
See the [container instructions](docs/CONTAINER.md), [local npm package](docs/NPM_CLI.md)
and [optional AI explanations](docs/AI_REVIEW.md#explain-an-update-from-a-ci-run).
For reviewed Python or npm functions, [preview which checks to prioritize](docs/AI_REVIEW.md#review-paths-and-test-observations)
using static paths and test observations. The model receives only categories
and counts when live review is enabled.
The development CLI also lets you [compare review priorities](docs/AI_REVIEW.md#compare-review-priorities)
with `depreach rank reports/checked -o reports/priority.json --html reports/priority.html`.
This includes [recorded build witnesses](docs/AI_REVIEW.md#rank-build-witnesses)
for Go, JVM, .NET, Rust, PHP, Ruby, Dart, Swift, Erlang, Elixir, Gleam, Deno, R, Julia, Haskell, OCaml, C and C++. The default preview is
offline and keeps the original CI result intact. To [prioritize calls across CI runs](docs/AI_REVIEW.md#compare-call-reviews-across-ci-runs),
add `--compare-run reports/web` for each additional service or language.
Use [`--unresolved`](docs/AI_REVIEW.md#prioritize-unresolved-call-reviews)
to queue unknown call results for manual review. The report shows why
some findings were left out and preserves the original policy decisions.
The [offline priority
checks](docs/AI_REVIEW.md#compare-priorities-offline) separate an incorrect
recommendation from an abstention or a rejected response.

To [compare proposed fixes](docs/AI_REVIEW.md#compare-repair-proposals)
across CI runs, use `depreach rank reports/api --repairs --compare-run reports/web -o reports/repairs.json --html reports/repairs.html`.
The report keeps the original exit codes, open findings and test results
visible. It never applies a change.

## Features

- **SBOM** — CycloneDX via cyclonedx-py for Python; an additional npm lockfile command preserves installation instances
- **npm SCA preview** — `python -m scripts.npm_inventory --input APP --output NEW_REPORT_DIR --scan`. The [source audit](docs/NPM.md) verifies package bytes, parses JS/TS, resolves supported imports and identifies function targets. `--entry-file main.cjs` traces static call candidates. JS/TS advisory reachability remains unsupported
- **Evidence in Actions** — Use [one external JSON file](docs/CI.md#attach-reviewed-evidence) to attach a catalog, local archives, entry points and optional test coverage to a read-only scan.
- **Reviewed JS targets** — Match a verified per-installation static path to a [version-specific catalog](docs/NPM.md#reviewed-targets). Runtime conditions remain unassessed.
- **WordPress** — Check [approved plugins and themes](docs/WORDPRESS.md) from a site inventory. Follow plugin dependencies and parent themes. Inactive installations remain visible.
- **Alpine Linux** — Match [installed subpackages](docs/APK.md) to source advisories by origin and release branch. See which binaries have a recorded dependency path and where virtual providers leave uncertainty.
- **Debian** — Check an exported [dpkg status database](docs/DPKG.md) against source advisories for the approved release. Trace each installed architecture separately and recheck saved inventory with `watch`.
- **Gleam** — Check [approved Hex releases](docs/GLEAM.md) in `manifest.toml`. Distinguish shared, main and development dependency paths, even when names differ from OTP applications. Follow [compiled calls from `main/0`](docs/GLEAM.md#review-compiled-gleam-calls) on Erlang/OTP 27.
- **Deno** — Follow [approved npm paths in Deno locks](docs/DENO_LOCK.md), including aliases and competing versions. [Trace direct ESM calls](docs/DENO_LOCK.md#review-deno-esm-calls) from JS or TS to a reviewed npm function in a specific peer instance.
- **CocoaPods, CPAN, GitHub commits and LuaRocks** — Match a [local advisory catalog](docs/PURL_ADVISORIES.md) against approved package URLs. Keep subspecs, authors and rockspec revisions distinct.
- **Objective-C and Swift** — Read [CocoaPods locks](docs/COCOAPODS.md) without running a Podfile. Check the exact subspec reached through a public dependency and keep local copies separate.
- **Perl** — Link required modules in a [Carton snapshot](docs/CARTON.md) to their CPAN distributions. Verify the author and release even when module versions differ.
- **Crystal** — Follow [production Shards dependencies](docs/SHARDS.md) through approved manifests. Check version requirements, tags and branches against a selected commit.
- **Zig** — Verify [source dependencies](docs/ZIG.md) against approved GitHub commits and archive hashes. Follow aliases and selected lazy dependencies without running the build.
- **Lua** — Trace [LuaRocks dependencies](docs/LUAROCKS.md) by namespace and revision. Follow [direct calls](docs/LUAROCKS.md#review-runtime-calls) through approved runtime modules while keeping test and build copies separate.
- **Reviewed Python targets** — Trace direct calls through [hash-verified wheels](docs/PYTHON_REACHABILITY.md#reviewed-python-targets-in-ci) from an explicit entry point. Optionally compare [function body lines recorded by tests](docs/PYTHON_REACHABILITY.md#compare-a-reviewed-target-with-test-coverage). The scan never installs those wheels.
- **C and C++** — Compare [Conan host and build paths](docs/CONAN_BUILD.md) for approved ConanCenter recipe revisions and exact binary configurations. Inspect [vcpkg installations](docs/VCPKG_BUILD.md) by triplet, port revision and installed features. [Trace direct Clang calls](docs/CPP_CALLS.md) to exact reviewed symbols in selected Linux x86-64 objects.
- **R** — Inspect [renv snapshots](docs/RENV_LOCK.md) for CRAN and [approved Bioconductor releases](docs/RENV_LOCK.md#approve-a-bioconductor-release). With a protected R 4.5 parse export, [trace namespace calls](docs/RENV_LOCK.md#review-r-namespace-calls) across registries and see where lazy evaluation prevents a conclusion.
- **GitHub Actions** — Inspect [workflow and composite dependencies](docs/GITHUB_ACTIONS.md) with `depreach ci . --github-actions --offline`. Match reviewed commits to public releases and see which declarations still use mutable refs.
- **Julia** — Follow [approved General packages](docs/JULIA_BUILD.md) from project roots to UUID-qualified dependencies. [Review direct method calls](docs/JULIA_BUILD.md#review-julia-module-calls) by module, symbol and argument count. Ambiguous type dispatch stays visible.
- **Haskell** — Inspect [Cabal install plans](docs/CABAL_BUILD.md) by unit ID. [Review direct IO calls](docs/CABAL_BUILD.md#review-haskell-io-calls) from `Main.main` through selected library units with a trusted GHC Core export.
- **OCaml** — Check [opam switch selections](docs/OPAM_BUILD.md) against public metadata. [Trace typed calls](docs/OPAM_BUILD.md#review-typed-ocaml-calls) from the entry expression to selected library functions, including definition and call lines.
- **Elixir and Erlang** — Scan [public Hex packages in Mix locks](docs/HEX_LOCK.md), [trace public production paths](docs/HEX_LOCK.md#approve-a-production-selection) or [approve public Rebar3 pins and paths](docs/REBAR_LOCK.md). Trace compiled [Elixir](docs/HEX_LOCK.md#review-compiled-elixir-calls) and [Erlang](docs/REBAR_LOCK.md#review-compiled-erlang-calls) calls to reviewed functions in transitive packages on OTP 27.
- **Mobile projects** — Discover Dart, Flutter and Swift locks automatically. Trace [main and development paths](docs/PUB_BUILD.md) through a trusted Dart export or [SwiftPM package paths](docs/SWIFT_BUILD.md) with observed checkout revisions. For Dart, [check resolved calls](docs/DART_CALLS.md) from an application entry to an exact hosted function. For Swift, [follow compiled calls](docs/SWIFT_CALLS.md) to a reviewed overload. The [CI guide](docs/CI.md) covers supported sources and disclosure of repository names when OSV is selected.
- **Vulnerability lookup** — Local VDB, offline OSV snapshots and opt-in OSV queries
- **Reachability** — Qualified Python symbols, scoped imports and re-exports, simple instances and inheritance, exact old-side patch context, and call-chain evidence
- **Caching** — SQLite cache keyed by project and dependency source contents, patch contents, analysis options and analyzer version
- **HTML report** — Interactive dependency graph, filter by package, zoom, “hide clean”
- **SARIF** — Output for ASPM / Code Scanning with reachability in `result.properties`

## Installation

DepReach is available on [PyPI](https://pypi.org/project/depreach/). Requires **Python 3.10+**:

```bash
pip install depreach
```
Or install from source:

```bash
git clone https://github.com/akiracrying/DepReach.git && cd DepReach
pip install .
```
## Quick start

```bash
depreach -i /path/to/your/project -o report.json
```

Reports are written to `reports/<project_name>/` (JSON, SBOM, HTML). Use `--sarif <file>` to also emit SARIF 2.1 with call paths.

### AutoFix preview in the development checkout

Install this checkout with `pip install -e ".[dev,node]"`. After a scan, inspect
the proposed actions without modifying the project or contacting a registry.

```bash
depreach fix --dry-run -i reports/my-app/report.json --requirements ./my-app/requirements.txt
depreach fix --dry-run -i reports/npm-scan/vulnerabilities.json -o proposed-updates.json
```

The [preview](docs/AUTOFIX.md) groups advisory evidence by package version,
identifies npm parents and can preview a simple Python pin change.
Candidates still need release, compatibility, build and rescan checks.
The [published 0.2.0 release](docs/releases/v0.2.0.md) predates this command.

For inventory generation, provide a resolved virtualenv, `poetry.lock`, `Pipfile`/`Pipfile.lock`, or pinned `requirements.txt`. A bare `pyproject.toml` or `uv.lock` is not supported yet. A requirements-only inventory may omit transitive dependencies; use the resolved environment when complete inventory matters. The scanner rejects missing package identities and unversioned inventory entries. VDB must contain both a populated index and vulnerability data; an incomplete database is a scan error.

The vulnerable package's exact PyPI source distribution is downloaded and checked against its registry SHA256. Sources for declared intermediate dependencies are prepared automatically; missing transitive versions remain explicit blockers. Additional source roots can also be supplied explicitly. No source package build/install hook runs during reachability analysis. Inventorying an existing virtualenv can invoke that environment's interpreter through cyclonedx-py; use environments you trust.

## Usage

```bash
depreach -i <input_dir> -o report.json [options]
```

| Option | Description |
|--------|-------------|
| `-i`, `--input` | Source code directory (required) |
| `-o`, `--output` | Report filename; output dir is `reports/<project_name>/` |
| `--skip-update` | Skip updating the vulnerability database |
| `--cache` | Cache reachability results in SQLite |
| `-j`, `--jobs` | Parallel jobs for reachability (default: 6) |
| `--ignore` | Comma-separated package names to ignore (e.g. `flask,requests`) |
| `--sarif` | Write SARIF 2.1 with status, limitations and call flows |
| `--dependency-source` | Additional dependency source root; repeat for intermediary libraries |
| `--package-source` | `pkg:pypi/name@version=path`: use explicitly supplied source for a package version |
| `--include-tests` | Include first-party tests in analysis roots (excluded by default) |
| `--target-environment` | JSON marker environment overrides for pinned requirements; defaults to scanner environment |
| `--requirements` | Explicit requirements file, relative to the input directory or absolute |
| `--all-environments` | Retain marker alternatives; conflicting versions cannot form one resolved runtime |

**Scan exit codes:** `0` = no known vulnerabilities in the supplied inventory; `1` = vulnerabilities, with no modeled path found for every finding; `2` = at least one reachable patch-associated function; `3` = inconclusive analysis with no reachable finding; `4` = scan/export failure. Argument syntax errors use argparse's standard exit code 2.

`1` is not a safety verdict. JSON uses `status` and a nullable `is_reachable`; `unknown` and `unsupported` are never exported as `false`. CLI, HTML and SARIF share the same semantics. This changes the previous JSON reachability shape; old cache records are ignored.

**Example**

```bash
depreach -i ./my-app -o report.json --cache --ignore "flask" --sarif report.sarif
```

## Output

| Artifact | Path | Description |
|----------|------|-------------|
| JSON report | `reports/<name>/report.json` | Vulns with CVE, severity, description, references, reachability |
| Scan summary | `reports/<name>/scan-summary.json` | Coverage, matched and ignored counts, VDB update status and input hashes even when no findings are reported |
| SBOM | `reports/<name>/<name>_sbom.json` | CycloneDX SBOM |
| HTML report | `reports/<name>/report.html` | Interactive graph, filter by package, zoom |
| SARIF | path from `--sarif` | SARIF 2.1 with `isReachable` in result properties (for ASPM) |

## Use as a library

```python
from depreach import run

vulns, exit_code = run(
    input_dir="./my-app",
    output_file="report.json",
    skip_update=False,
    cache=True,
    jobs=6,
    ignore="flask,requests",
    sarif_path="report.sarif",
)
# exit_code: 0 = no CVEs, 1 = no modeled path, 2 = reachable, 3 = inconclusive
```

Reviewed vulnerability models remain separate from patch candidates. JSON includes
mapping evidence levels, unsupported change kinds and explicit source blockers.
See [the labeled evaluation corpus](docs/EVALUATION.md) for measured coverage
and known abstentions; these measurements do not establish ecosystem accuracy.

See the [product roadmap](docs/ROADMAP.md), [prioritized backlog](docs/BACKLOG.md)
and [development and release process](docs/DELIVERY.md). The [engineering checklist](docs/NEXT_STEPS.md)
tracks the underlying analysis requirements.

## Optional AI second opinion

The current checkout can review existing JSON evidence through OpenAI, DeepSeek
or Claude. Preview the request with `python -m scripts.ai_review --dry-run`;
provider/model and input/output arguments are required. Opinions stay separate
from static verdicts. See [configuration and examples](docs/AI_REVIEW.md).

Saved reports can be refreshed with `python -m scripts.html_report` without
rescanning. The updated view adds status counts, search and combined filters,
compact evidence disclosures, and a collapsed package map with fewer labels.

## Verification

Reproduce the [inventory and call checks](docs/ADAPTER_CHECKS.md#run-the-inventory-checks)
from a trusted development checkout. Inspect the offline HTML report to
see which assertions passed for each input and which native suites ran.

```bash
pip install -e ".[dev,node]"
python -m pytest tests -q
python -m scripts.benchmark_python --clone
```

Unit and regression tests run without external network access or a populated VDB. The optional benchmark downloads pinned Requests/Werkzeug sources and real fix diffs, analyzes eight small caller programs, and writes evidence to `reports/python-benchmark/`. It never executes the target programs. These probes are a regression corpus, not a measurement of accuracy across the Python ecosystem.

See [the Python roadmap and observed limits](docs/PYTHON_REACHABILITY.md) before using results in CI policy.

## License

MIT. See [LICENSE](LICENSE).
