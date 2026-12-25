# Sprint 1 archive

[Active backlog](BACKLOG.md) · [Roadmap](ROADMAP.md) · [Delivery](DELIVERY.md) · [Original queue and full run ledger at ab47e11](https://github.com/akiracrying/DepReach/blob/ab47e1175038b65febb57fb7dd5e2bf4505cd94a/docs/BACKLOG.md)

This snapshot of `codex/product-roadmap` includes the pilot, initial delivery work, Sprint 1 and entries the old plan grouped under Sprints 2–6. The new backlog owns scheduling and current status. The tables here group the 137 original tickets by subsystem and keep the owners and status recorded at the snapshot.

- **Review** covered 134 tickets awaiting integration review. The rows describe scope. Each result below applies only to its tested revision and environment.
- **Active** covered DIST-01. Distribution preparation was in progress.
- **Blocked** covered PILOT-02 and PILOT-03. A real draft required a selected repository and permission to create PRs. The benchmark needed approved projects and independent reference data.

A successful branch run alone cannot establish that a change reached `main`, shipped to a registry or ran against a customer project.

## Original acceptance cases

### Inventory and paths

- INV-01 kept the findings array, `run()` interface and exit codes stable. A new run owns its own summary. When the main output uses the name `scan-summary.json`, the CLI should print a free sibling name for the summary. Database and export failures must never reuse a stale success.
- One flat `A==1.0` pin with no matches counts as one checked component and leaves transitive coverage unconfirmed. Missing completeness metadata stays unknown. Two installations of one PURL count separately from the unique version. One ignored match counts as one original match, one exclusion and zero displayed findings.
- GRAPH-01 and VIEW-01 kept lockfile evidence separate from installed-tree verification. Two copies of a version under different parents give two paths. A diamond needs a deterministic shortest path and visible alternate parents. Cycles must terminate. Check workspaces, aliases, peers, optional and required gaps, development scope, depth limits and unknown roots. Escape special characters in HTML.
- An installation path cannot supply a call edge. Inventory-only JS/TS findings retained `unsupported` and `is_reachable: null` across formats. SARIF installation paths belong in properties, separate from code flows.

### Static analysis and review

- Preserve `reachable`, `no_path_found`, `unknown` and `unsupported`. The latter two have `is_reachable: null`. Reserve `no_path_found` for a supported search with sufficient evidence. An inconclusive bounded search must explain its limits. A static path or a patch association alone cannot establish runtime exploitability.
- PY-02 traced direct synchronous calls in a modeled Python subset through two synthetic wheels. Verify version, module hashes and source, isolate base and head snapshots, and check shadowed imports. Keep import-only observations and trusted test coverage separate from call paths.
- MAP-01 and JS-02 covered a narrow JavaScript subset. Match the precise npm instance, archive, module, symbol and trusted version-specific target. Missing or unverifiable target evidence remains inconclusive. Another installed copy cannot supply the evidence. Dynamic, transformed and native calls can leave gaps.
- Never execute scanned packages or a checkout's interpreter for static analysis. Treat advisories, archives and model output as untrusted. Keep AI optional. A missing provider or malformed opinion must preserve verdicts, exit codes and original reports.

### Repair and verification

- FIX-00 grouped all known advisories by PURL and kept each npm location and direct parent. A simple exact Python pin could receive a suggested line replacement. Preview left project files, original reports and tests untouched.
- The initial planner withheld edits for absent or conflicting hints, already flagged targets, markers or hashes. Check PEP 440 equivalence, placeholder data, occupied output paths and offline operation. In three independent lock snapshots the affected copies fell from two to one to zero. Installed-tree completeness and advisory ranges still needed evidence.
- The later pilot required fresh scans and `--require-complete`. Failed regression tests prevented writes. Losing a previously verified required edge left the finding unconfirmed even with zero current matches. A documented mitigation kept the underlying risk open.

## Recorded checks

These are historical observations from the original ledger. Synthetic cases and skipped cases stay separate from evidence about real deployments.

| Check | Evidence and limits |
|---|---|
| Initial local suite | Windows with Python 3.11 and Node 24 passed 675 tests, up from 592 at baseline. One existing symlink test was skipped. Independent review caught alias and version equivalence, npm instance mismatch, dry-run logging and empty export issues. |
| Static corpus | Of 20 offline cases, 7 had positive paths, 10 had negative paths and 3 had expected uncertainty. The 17 decidable cases had zero wrong answers and zero abstentions. Ten external cases were excluded. |
| Separate CI corpus | Inventory and constraints matched all 14 reference projects. Advisory matching resolved 12 of 14 observations. Two were incomplete. Six of ten paths were recovered, four lacked evidence and all ten call reachability observations remained `unsupported`. |
| AutoFix boundary | The synthetic demo updated a Python pin and two npm copies while leaving a Go risk open. Fourteen tests covered the scanner, verifier and simulated GitHub boundary, including tampered files, skipped execution and changed branches. Full graph re-resolution remained outside scope. |
| Reports and AI | DOM checks covered D3 present and absent, empty results, escaping and update suggestions. AI used previews and mocks. Supply-signal comparisons and AI previews matched byte for byte between checkout and wheel. Tampered files failed validation before model requests. |
| npm supply policy | A clean 1.0.0 to 1.1.0 update returned 0. A new install script returned 1 with zero CVEs. Conflicting checksums or a lost required edge returned 3. |
| Distribution | All 98 local packaging and release checks passed without registry calls. A 71-wheel bundle installed offline on Windows amd64 with CPython 3.11.18. The clean installation passed `pip check`, the extended demo and pnpm CLI checks. |
| Pilot and comparison | [All 15 jobs on d04c03d](https://github.com/akiracrying/DepReach/actions/runs/51240844028) passed. The main Linux Python 3.11 suite passed 12,113 tests with 138 skips. The isolated Node job exercised a rejected change and retry. Two lost-edge cases returned 0 on 83e52cb and 3 with one unconfirmed finding on d04c03d. |
| Watch artifact | [All 15 jobs on fce6a06](https://github.com/akiracrying/DepReach/actions/runs/51241758891) passed after retry. The upload had a valid ID and SHA-256 but immediate name lookup failed. CI-11 switched verification to that ID with one clean-directory retry. [All 15 jobs on 599f740](https://github.com/akiracrying/DepReach/actions/runs/51243005718) passed on the first attempt, with 12,129 passes and 138 skips in the main Linux Python 3.11 suite. |
| Installed inventory | On Windows, metadata and `pip inspect` agreed on 73 components and 100 edges including pip and setuptools. Only two components had PURLs. The 71 locally sourced wheels lacked confirmed PyPI provenance. Both reports remained partial. |

## Archived tickets

### Pilot, operations and evaluation

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| EVAL-01 | Review | Coordinator + dep_qa | Freeze independently labeled Python and npm holdouts split by project. Measure inventory, matching, paths and abstentions separately. |
| OPS-00 | Review | Coordinator + dep_release | Prepare the roadmap, agent profiles, sprint skill and PR template. Test isolated sdist and wheel installs, metadata, CLI and models in CI. |
| PILOT-01 | Review | dep_integrations + dep_qa | Rehearse a two-instance repair offline. Failed tests prevent writes and loss of a required edge blocks clearance. |
| PILOT-02 | Blocked | Coordinator + dep_integrations | Exercise a real draft on an approved repository, including duplicate prevention, stale bases and read-only fork checks. |
| PILOT-03 | Blocked | dep_graph + dep_reach + dep_qa | Benchmark 3–5 agreed projects against reference data for versions, instances, edges, errors, abstentions and p95 check time. |
| QA-01 | Review | dep_qa | Agree on expected outcomes independently before looking at results. Include unknown cases and verify the integrated build. |
| RC-01 | Review | dep_release + dep_qa | Document setup, write boundaries, unresolved risks and distribution checks for a pinned commit. Plan the pilot without starting it. |

### Inventory, package identity and dependency graphs

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| DOTNET-01 | Review | dep_graph | Read NuGet project.assets.json without running the project. Separate framework and runtime graphs and resolve target-specific roots. |
| ENV-01 | Review | dep_graph | Reconstruct installed edges from saved pip inspection or explicit METADATA imports without executing packages. Check duplicates and missing versions. |
| GRAPH-01 | Review | dep_graph | Find deterministic shortest npm installation paths by instance, using resolved edges and edge types in the selected environment. |
| GRAPH-02 | Review | dep_graph | Reconstruct Python paths from declarations and resolved versions. Handle extras, markers, cycles, incompatible requirements and missing intermediates. |
| GRAPH-03 | Review | dep_graph | Join requirements.in, pinned requirements.txt and Requires-Dist metadata. Check diamonds, conflicts and missing intermediates without inventing paths. |
| GRAPH-04 | Review | dep_graph | Import saved Go package dependencies, preserving selected module versions, package paths and unresolved edges separately from go.mod declarations. |
| GRAPH-06 | Review | dep_graph + dep_qa | Reconstruct Composer paths from consistent manifests and locks with supported constraints. Separate development dependencies and unresolved links. |
| INV-01 | Review | dep_graph | Always emit Python `scan-summary.json` v1 with source, completeness, checked components and unfiltered matches, including empty scans. |
| INV-04 | Review | dep_graph + dep_qa | Accept an explicit JSON path with `--pip-inspect`. Auto-detect only `pip-inspect.json` and distinguish components from PURLs. |
| JVM-01 | Review | dep_graph | Import Maven dependency trees with root paths, scopes, groups and classifiers. Expose unresolved edges and version conflicts. |
| LOCK-01 | Review | dep_graph | Resolve uv.lock against pyproject.toml, groups and target environment. Check inventories and edges against snapshots with incompatible alternatives. |
| LOCK-02 | Review | dep_graph | Validate npm semver, engines, OS, CPU and libc. Test production and development profiles independently. |
| LOCK-03 | Review | dep_graph + dep_integrations + dep_qa | Read text bun.lock without invoking Bun. Check direct and transitive npm entries, root agreement and development scope. |
| POLY-01 | Review | dep_graph | Add lockfile adapters and CycloneDX import with explicit version, provenance and coverage gaps for each format. |
| POLY-02 | Review | dep_graph | Model pnpm 9 workspaces and per-copy peer context. Handle incomplete graphs, links and duplicate YAML keys. |
| POLY-03 | Review | dep_graph | Inspect exact Maven and NuGet declarations locally, without fetching parents or running builds. |
| POLY-04 | Review | dep_graph | Read Yarn Classic and Berry locks, including multiple versions, workspaces and local sources, without invoking Yarn. |
| POLY-05 | Review | dep_graph | Import SPDX 2.2/2.3 JSON, preserving instances, reverse edges and unconfirmed roots without fetching external documents. |
| POLY-06 | Review | dep_graph | Read Dart and Flutter `pubspec.lock`. Cover hosted, SDK, local, Git and alternate sources, duplicates and incomplete transitive coverage. |
| POLY-07 | Review | dep_graph | Read Swift Package.resolved v1–3. Check identity, unreleased branches, local paths, conflicts and unknown formats. |
| SRC-01 | Review | dep_reach | Match Python source manifests by PURL and root. Preserve downloaded source versus explicit override provenance through cache hits. |

### Advisory matching, risk and supply policy

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| DATA-01 | Review | dep_graph | Distinguish database updates, current snapshots, skips, failed refresh with usable fallback and absence of usable data. |
| DATA-02 | Review | dep_graph | Normalize OSV identifiers, aliases, withdrawals and multiple ranges with provenance. Test disagreements, prereleases and multiple fix branches. |
| DATA-03 | Review | dep_graph | Batch OSV requests without paths. Handle per-item pagination and record revision checks. Retain uncertainty on partial failures. |
| DATA-04 | Review | dep_integrations | Read Rust versions from a snapshot or explicitly allowed crates.io sparse index. Validate names, request budgets and missing metadata. |
| DATA-05 | Review | dep_integrations | Read trusted saved Go download records in watch. Require exact versions and both checksums. Ignore cache paths. |
| DIFF-01 | Review | dep_integrations | Compare base and head on the same database using stable IDs and relative paths. Distinguish new risks, database updates and coverage loss. |
| DIFF-02 | Review | dep_integrations | Track distinct Maven paths and scopes and .NET targets in `--new-only`. Ignore parent-only version changes. |
| GO-02 | Review | dep_graph + dep_reach + dep_qa | Compare OSV affected packages to Go build imports. Distinguish confirmed, absent and insufficient import evidence without asserting call reachability. |
| GO-03 | Review | dep_graph + dep_release + dep_qa | Require explicit `--allow-go` for public module resolution with Go verification. Use pinned tooling, exact versions and public checksums. |
| MATCH-01 | Review | dep_graph | Compare supported Maven and NuGet OSV ECOSYSTEM ranges. Test boundaries, prereleases, revisions and invalid versions. |
| RISK-01 | Review | dep_graph | Match local CISA KEV and FIRST EPSS by CVE and aliases. Check completeness, missing scores, freshness and report propagation. |
| RISK-02 | Review | dep_integrations | Offer explicit downloads from fixed daily sources without application data. Validate limits, corruption and restricted FIRST redirects. |
| SUPPLY-01 | Review | dep_graph | Compare npm instances for changed or missing integrity, source changes and newly declared install scripts before advisory matching. |
| SUPPLY-02 | Review | dep_integrations | Gate new npm supply signals separately from CVEs. Keep signals even with zero advisory matches and avoid installation. |
| SUPPLY-03 | Review | dep_graph + dep_integrations + dep_qa | Compare pnpm v9 integrity in PRs. Deduplicate shared transitive versions, distinguish version changes and retain uncertain source status. |

### Call paths and optional AI review

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| AI-01 | Review | dep_integrations | Distinguish blocking and nonblocking source gaps in dry runs. Limit fields and exclude sensitive paths and raw errors. |
| AI-02 | Review | dep_integrations | Explain repair options with evidence references. Check invalid citations, provider outages and cost limits. Exclude source by default. |
| AI-03 | Review | dep_integrations | Explain npm supply signals from verified reports. Check SHA-256 and package identity before sending only categories and counters. |
| AI-04 | Review | dep_integrations | Offer optional post-scan explanations in a separate action step with scoped credentials, limits and a secret-free preview. Preserve scan results on failure. |
| AI-05 | Review | dep_reach + dep_integrations + dep_qa | Limit path and coverage explanations to verifiable counters and flags. Exclude function and file names and unsupported conclusions. |
| AI-06 | Review | dep_graph + dep_integrations + dep_qa | Recheck dependency paths against the SBOM before optional cross-ecosystem explanations. Send only counters and fixed flags. |
| JS-01 | Review | dep_reach | Trace explicit CJS and ESM entries across two libraries. Test unused imports, shadowing, duplicates and unresolved dynamic calls. |
| JS-02 | Review | dep_reach | Join paths only to confirmed exact-version targets. Check callbacks, receiver identity, returned functions, TypeScript transformations and native modules. |
| JS-03 | Review | dep_reach | Match V8 function coverage to one reviewed npm instance by path, module bytes and UTF-16 offsets. Avoid cross-instance inference. |
| MAP-01 | Review | dep_reach | Tie declared fixes to exact versions, renames and reviewed models. Exclude incidental refactors and unsupported edits. |
| PY-01 | Review | dep_reach | Trace Python entries, handlers and callbacks through registration, invocation and loss. Explain differences from all-functions mode. |
| PY-02 | Review | dep_reach | Check Python paths through two libraries to reviewed version-specific targets. Verify wheel and module hashes and handle shadowing and missing source. |
| PY-03 | Review | dep_reach | Match trusted coverage.py function body lines to the reviewed Python version and verified wheel. Keep import-only or mismatched evidence inconclusive. |
| REACH-04 | Review | dep_reach + dep_qa + dep_release | Accept one evidence file for reviewed targets and optional Python or Node coverage in CLI and action. Preserve source mismatch gaps. |

### Repair, migration and mitigation

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| FIX-00 | Review | Coordinator | Preview local update plans from saved findings. Keep risks open when evidence for a fixed version is missing. |
| FIX-01 | Review | dep_graph | Select minimal npm and Python upgrades. Reanalyze both diamond paths and explain conflicts and alternatives. |
| FIX-01A | Review | dep_graph | Check Python candidates against release data, all advisory ranges and interpreter constraints. Reject yanked, absent and incompatible versions. |
| FIX-01B | Review | dep_graph | Recompute candidate npm locks in isolation. Compare parent and lock-only changes, duplicate versions, peer conflicts and residual findings. |
| FIX-02 | Review | dep_graph | Extend candidate selection to explicitly allowed registries. Check partial responses, ambiguous names, request budgets and offline behavior. |
| FIX-03 | Review | dep_graph | Recheck a single-root crates.io Cargo.lock update against incoming constraints, checksums and new warnings. |
| FIX-04 | Review | dep_graph | Recheck paired Python requirements after updates. Stop writes on upper-bound violations, root changes or graph gaps. |
| FIX-05 | Review | dep_graph | Preview a single transitive uv.lock update using trusted offline uv and cache. Compare edges, versions and artifacts for unintended changes. |
| FIX-06 | Review | dep_graph | Propose consistent stable Go updates on the same major path. Distinguish package imports from module requirements. |
| FIX-07 | Review | dep_graph | Stage one go.mod and go.sum change with fully pinned modules, rechecking local metadata, archives and parent constraints. |
| FIX-08 | Review | dep_graph | Update all matching npm v3 positions with unchanged dependencies. Recheck releases, parent ranges, children, fresh scans and tests. |
| FIX-09 | Review | dep_graph | Update exact Python pins with one universal wheel SHA-256 per package. Verify all hashes, preserve formatting and require both checks. |
| FIX-10 | Review | dep_graph | Update one direct or transitive package in a single-root pnpm v9 lock. Verify parent ranges, manifest agreement and SHA-512. |
| FIX-11 | Review | dep_integrations | Offer manual Maven and NuGet update plans by verified instance with direct parent, target context and conservative stable-version hints. |
| FIX-12 | Review | dep_integrations | Prepare one coordinated .NET 8 NuGet edit across C# project and lockfile, checking constraints and trusted local archives. |
| FIX-13 | Review | dep_graph + dep_release + dep_qa | Update one direct or transitive Maven dependency in a simple root POM using trusted local artifacts, SHA-256, closed graph and rescan. |
| MIG-01 | Review | dep_integrations | Preview a separate call-site diff and regression test for an exact Python version pair using an external rule. Check local shadowing and rebinding. |
| MIG-02 | Review | dep_qa | Preserve original tests and both inputs. Run an extra case in isolation before and after the change. Withhold unverified edits. |
| MIT-01 | Review | dep_integrations | Separate missing evidence from confirmed lack of a fix. Keep the finding open with a documented mitigation, owner and review date. |
| MIT-02 | Review | dep_integrations | Verify an approved JSON feature disablement against external policy, exact package and checksums before isolated testing and application. |

### Trust, verification and draft changes

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| BOT-01 | Review | dep_integrations | Create or refresh one policy-controlled draft with verified diff and evidence. Revalidate after a base SHA change. |
| BOT-02 | Review | dep_release | Scope monorepo drafts to a verified Git subtree. Match the root and profile before submission. |
| BOT-03 | Review | dep_release + dep_qa | Restrict trusted Go drafts to one public-module project, built-in tests and exact go.mod and optional go.sum edits. |
| TRUST-01 | Review | dep_graph | Scan untrusted PRs from manifests and locks. Never invoke a planted interpreter, dependency installation or package scripts. |
| VERIFY-01 | Review | dep_release | Compare baseline and candidate builds and tests in one environment. Record commands, SHAs, rescans, new findings and coverage changes. |
| VERIFY-02 | Review | dep_release | Compare both Python copies using pinned, verified wheels. Refuse missing evidence, empty test runs and skips. |
| VERIFY-03 | Review | dep_release | Compare Linux `node:test` runs using verified archives and exact npm v3 locations. Reject tampering, engine mismatches and skips. |
| VERIFY-04 | Review | dep_qa | Exercise real offline uv on a temporary copy. Simulate failures, input tampering, timeout and extra changes. |
| VERIFY-05 | Review | dep_qa | Check offline Linux Go builds with and without transitive imports, conflicting versions, replacements and broken graphs. |
| VERIFY-06 | Review | dep_release | Validate two synthetic module versions and checksums using Linux Go. Block changes after corrupt archives or failed tests. |
| VERIFY-07 | Review | dep_release | Discover nested Node tests and conventional filenames. Compare host and sandbox test selection and block failed nested tests. |
| VERIFY-08 | Review | dep_release | Allow explicit pytest src layouts in pyproject.toml. Reject package shadowing, links and arbitrary paths. Verify in Docker. |
| VERIFY-09 | Review | dep_release | Verify archives and manifests, assemble a single-root pnpm v9 tree in an offline container and compare identical Node tests. |
| VERIFY-10 | Review | dep_integrations + dep_fix + dep_qa + dep_release | Run `--verify-go` before and after module edits in separate offline containers. Require local archives, confirmed versions and identical nonempty passing tests. |

### Workflow generation and continuous integration

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| AUTO-01 | Review | Coordinator | Discover projects and unify CI scans, reporting, explicit skips and local or network data selection. |
| AUTO-02 | Review | dep_release | Bind prepared distributions to an exact action revision for `init`. Verify out-of-tree installs and reject substituted SHAs. |
| AUTO-03 | Review | dep_integrations | Detect up to eight independent Python and npm projects. Share the PR scan, separate verification and reject ambiguous or overlapping roots. |
| AUTO-04 | Review | dep_integrations | Select node:test in `init` and `doctor` for eligible pnpm roots and subprojects. Restrict drafts to verified changes. |
| AUTO-05 | Review | dep_integrations | Generate a read-only fleet job for multi-service autofix. Accept only expected service artifacts from the same run. |
| AUTO-06 | Review | dep_integrations | Keep eligible Python and Node drafts separate from read-only Go and Maven services. Preserve the full PR scan and summary. |
| AUTO-07 | Review | dep_integrations | Require explicit credentials and a manual or scheduled default-branch run for built-in single-root action autofix. |
| AUTO-08 | Review | dep_integrations + dep_qa + dep_release | Generate PR checks, daily watch and separate verified drafts with `init --autopilot`. Fall back to read-only when verification is unavailable. |
| AUTO-09 | Review | dep_integrations + dep_qa | Support explicit OSV selection across GitHub, GitLab, watch and autopilot. Default to local data and disclose network transfer. |
| AUTO-10 | Review | dep_integrations + dep_graph + dep_qa | Include independent Rust, PHP, Ruby and .NET services in read-only summaries alongside Python and Node. Disable writes on ambiguity. |
| AUTO-11 | Review | dep_integrations + dep_qa | Select a single Go module profile only with explicit consent. Reject missing tests, workspaces, linked projects and ambiguous versions. |
| AUTO-12 | Review | dep_integrations + dep_qa | Build an autopilot overview and separate reports for two to eight read-only services. Recheck project ownership before scanning. |
| AUTO-13 | Review | dep_integrations + dep_qa | Include isolated Bun services in read-only autopilot summaries alongside independently eligible Python drafts. |
| CI-01 | Review | dep_integrations | Add GitHub reports and SARIF with observation and explicit policy modes. Test secret-free forks, upload failures and expiring exceptions. |
| CI-02 | Review | dep_integrations | Generate revision-pinned GitHub and GitLab checks without overwriting user files. Keep PR checks read-only. |
| CI-03 | Review | Coordinator | Prepare a PR check and separate draft workflow from a profile. Fall back to read-only on ambiguity and offer optional scheduling. |
| CI-04 | Review | dep_integrations | Add local `doctor` checks for project inputs, database readiness, damaged snapshots and CI profiles. |
| CI-05 | Review | dep_graph | Withhold write workflows for contradictory Python constraints. Allow explicit Python targets and trusted offline PyPI snapshots in the action. |
| CI-09 | Review | dep_release | Reduce repeated Maven Central traffic. Bound retries on HTTP 429 and fail cold starts when the plugin is unavailable. |
| CI-10 | Review | dep_release + dep_qa | Compare a synthetic direct and transitive inventory to native Bun in isolation. Disable networking and host writes and verify input identity. |
| CI-11 | Review | dep_release + dep_qa | Verify saved watch results by upload ID. Retry a failed download once in a separate directory without substituting artifacts. |

### Monitoring and service aggregation

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| WATCH-01 | Review | dep_integrations | Recheck saved SBOMs after database changes. Resume repair planning on new releases and suppress duplicate notifications. |
| WATCH-02 | Review | dep_integrations | Track severity changes and mitigation expiry. Retain known risks through missing data and avoid duplicate events. |
| WATCH-03 | Review | dep_integrations | Let CI exit 1 for selected new watch events while preserving artifacts and distinguishing unchanged state. |
| WATCH-04 | Review | dep_integrations | Aggregate verified CI and watch reports offline across services by PURL and advisory. Preserve locations, priorities and gaps. |
| WATCH-05 | Review | dep_integrations + dep_qa + dep_release | Recheck saved inventories without source or write access in the action. Gate selected events, save reports and deduplicate repeats. |
| WATCH-06 | Review | dep_integrations + dep_qa + dep_release | Generate a separate watch workflow. Refresh snapshots on SHA changes and validate trusted artifacts before reuse. |
| WATCH-07 | Review | dep_integrations + dep_qa + dep_release | Configure selected release registries and external mitigation policy on initial scans and rechecks. Reject incomplete setup. |
| WATCH-08 | Review | dep_graph + dep_integrations + dep_qa | Emit a newly confirmed affected Go import once when an advisory changes. Require comparable, complete exports. |
| WATCH-09 | Review | dep_integrations + dep_qa | Report new and withdrawn fix hints for an existing package, including the first suggestion and withdrawal of the last. |

### Reports and demonstrations

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| DEMO-02 | Review | dep_integrations | Extend the offline demo with Rust and npm updates, open risks, Python migration preview and recheck using isolated fixture data. |
| DEMO-03 | Review | dep_integrations | Preview feature disablement without changing original bytes. Keep the unpatched finding open. |
| DEMO-04 | Review | dep_integrations + dep_qa | Add an offline `demo --extended --ai-preview` report for duplicate transitive instances, preserving the default scenario. |
| UI-01 | Review | dep_integrations + dep_qa | Show unresolved comparisons, source and reason even at zero current findings. Clear the warning after a verified fix. |
| VIEW-01 | Review | dep_integrations | Export per-instance installation paths to JSON, HTML and SARIF properties separately from code flows. Preserve older reports. |
| VIEW-02 | Review | dep_integrations | Explain completeness and snapshot age in CLI and HTML even with zero matches. Avoid stale Python and npm summaries. |
| VIEW-03 | Review | Coordinator | Build a standalone offline HTML view for versions, open risks and test results. Escape untrusted text and support empty scans. |
| VIEW-04 | Review | dep_integrations | Distinguish advisory suggestions from selected versions in HTML. Show parents and rejection reasons. Test unsafe strings and empty data. |
| VIEW-05 | Review | dep_integrations | Report watch results in HTML and Markdown. Separate database changes, releases and unresolved risks. Test state transfer and escaping. |
| VIEW-06 | Review | dep_integrations | Display AI suggestions, supporting data and references on a separate HTML page. Treat output as inert text. |

### Packaging and publication readiness

| ID | Status | Owner | Archived scope |
|---|---|---|---|
| DIST-01 | Active | dep_release | Prepare verifiable OCI delivery after PyPI readiness, then npm and clean installation checks on supported platforms. |
| DIST-02 | Review | dep_release | Run the npm launcher with trusted external Python and an installed wheel. Verify exact files, same-version mismatches and exit codes. |
| DIST-03 | Review | dep_release | Build a platform-specific wheel bundle. Verify offline installation into a fresh environment, relocation and platform rejection. |
| DIST-04 | Review | dep_release + dep_qa | Validate CI preview wheels and npm packages against checksums, pinned revision and expected contents. Test clean installation. |
| DIST-05 | Review | dep_release + dep_qa | Assemble a reproducible offline runner ZIP and one-command installation from a trusted checkout. Verify the archive hash before reading contents. |
| REL-01 | Review | dep_release | Check version, source commit, CI and release notes before publication. Prepare OIDC and rejection tests without uploading packages. |
