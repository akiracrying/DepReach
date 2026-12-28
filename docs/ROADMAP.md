# DepReach product roadmap

[Linux quick start](START.md) · [Engineering queue](BACKLOG.md) · [Delivery gates](DELIVERY.md) · [Sprint 1 archive](SPRINT_01.md)

## Current priority · Zero-Config Autopilot

Give developers and coding agents one `depreach-sca` check in a pipeline. Prioritize a usable first run and verified repairs before expanding the language catalog. The [delivery queue](BACKLOG.md#zero-config-autopilot) tracks four milestones.

1. Generate [one reusable Ubuntu check](AUTOPILOT.md). Scan without credentials, report the release decision, and explain what to check next in Markdown and JSON. Include optional model review and reviewed call checks. Isolate draft permissions in trusted maintenance. A failed provider must leave the original decision intact.
2. Discover application calls from the checkout automatically. Match package imports to the scanned version and installation. Separate calls to a parent from calls to the affected dependency. Keep the target unresolved without matching reviewed evidence. Extend this to verified build inputs and call targets.
3. Expand tested repairs and temporary controls. A Critical finding with a reviewed call path and no verified update must block the default release check and identify a mitigation to test. Never close a risk on an AI suggestion.
4. Validate onboarding with ten consented projects. Measure time to a first useful result, evidence quality and successful repairs. Record failed installs, incomplete scans and regressions.

## Product outcome

A developer should be able to install DepReach on a Linux runner and get a useful review on the next pull request. For each affected installation, show the version, parent chain, relevant call paths, test observations, unresolved questions and safest next action. When a supported change passes verification, a trusted job can prepare a draft. Keep outstanding risks visible until a fresh scan confirms the repair.

A reference scenario drives the roadmap. Install two copies of the same npm package, invoke only one and verify that the report identifies the called copy. Reject a candidate that breaks tests. Check a passing candidate against a fresh inventory and account for **both** copies. Reproduce the journey without an AI provider before measuring the value of optional review.

## Combined sprint 2–3

Sprints 2 and 3 share one acceptance review. The development branch builds on the [Sprint 1 baseline](https://github.com/akiracrying/DepReach/actions/runs/51243846474). See the [queue](BACKLOG.md) for verification and outstanding integration gates.

| Work | What a developer can try | Counterexample to preserve |
| --- | --- | --- |
| EN-02 | Follow the English [quick start](START.md), read the reports and select a workflow. Authored interfaces, code, documentation and examples use English. | A package name or a path containing Unicode must retain its identity. |
| LINUX-02 | Retrieve the [offline Linux x86-64 or ARM64 kit](PREVIEW.md#linux-offline-installation) for a qualifying build and check its SHA-256. Test a clean install in another Ubuntu job with the matching CPython and platform. Keep Windows compatibility checks. | A modified ZIP must fail before an environment is installed. A platform mismatch requires a compatible build. |
| REACH-03 | Use [automatic entry point discovery](CI.md#discover-a-call-entry-point) for a single Python or npm project and an approved artifact. Generate an isolated read-only GitHub job and preview the optional AI request. | Ambiguous entry points must stop automatic selection. An import alone cannot establish a call. A stale test capture must stay inconclusive. |

The scanner can infer an entry without a hand-written bundle descriptor. A trusted build or reviewer still supplies the version-specific target catalog and archives. A trusted producer can [seal the inputs](CI.md#seal-a-review-artifact) with the build identity. The generated job restores a selected artifact and requires an independently approved digest. The optional model integration explains existing evidence and [compares review priorities](AI_REVIEW.md#compare-review-priorities) for locally enumerated candidates. It does not create graph edges, select targets or override a scanner decision.

## How a change travels through CI

1. **Set up.** Start with [`depreach init . --sca`](AUTOPILOT.md) for a full release gate. The steps below describe the alternative `depreach init . --autopilot` profile with PR comparisons and a separate monitor. Add `--reachability` for the separate reviewed job when the required artifact exists. Review the YAML and use `--write` to create new files. Setup alone never activates workflows or changes settings. [GitLab and other runners](CI.md#gitlab-and-other-runners) have separate setup instructions.
2. **Compare the PR.** Read the proposed checkout and its base with read-only permissions. Autopilot defaults to a High and Critical threshold for new findings and additional affected instances. A passing comparison can coexist with older unresolved findings. A manual full scan covers the whole inventory.
3. **Explain the installation.** Discover versioned inputs and build exports. Preserve conflicting versions, installation identity, target environment, available dependency paths and missing edges. The default provider is VDB. Explicit OSV API mode shares identifiers and versions. An offline run uses a supplied snapshot.
4. **Review calls.** The optional Ubuntu job runs manually on the default branch and, with autopilot, at 05:47 UTC. It selects a single entry, verifies reviewed inputs and records static and optional test evidence separately. A [preview](AI_REVIEW.md#review-paths-and-test-observations) shows structured data locally without sending it to a model.
5. **Try a repair.** Eligible trusted jobs can check original and modified copies in isolation, compare test outcomes, rescan and prepare a draft. A failed check blocks delivery. Compare affected instances after the change. See [verified updates](AUTOFIX.md) for supported profiles, networking and permissions.
6. **Keep monitoring.** A scheduled [watch](CI.md#recheck-without-a-checkout) can recheck an inventory for unchanged code. When a protected OSV snapshot is available, `watch --previous-advisories` can reproduce the original observations first. Track new advisories, changed fix hints and expiring mitigations where configured. After a code change, build a fresh inventory. A disappearing dependency path or a newly available version alone cannot close a risk.

When no verified update exists, keep the affected copy, owner, reason, mitigation and review deadline together. Test any approved temporary code or configuration control. Lockfile changes can also trigger a separate [supply chain review](CI.md#review-npm-lock-changes-before-a-cve). Keep suspicious changes distinct from published advisories and confirmed impacts.

## Evidence contract

The CI summary retains `depreach.ci` schema version 1. Automatic discovery adds `projects[].entrypoint_discovery` with mode and count. The existing per-finding fields remain readable by consumers of explicit evidence. Compare JSON, HTML, the job summary and SARIF in regression tests. Version any incompatible contract change before adding language adapters.

| Question | Evidence to retain | Limit |
| --- | --- | --- |
| What is present? | Manifest, lockfile, build export or SBOM, package version, instance and advisory snapshot | An affected version can exist without being invoked. |
| Why is it installed? | Supported edges and paths from roots to each installation with target selection | A package edge says nothing about a specific function call. |
| Which calls are modeled? | Entry, versioned symbol, reviewed mapping, matching source and archive fingerprints, static witnesses and gaps | A path to a changed function alone cannot establish advisory relevance. |
| What did a test exercise? | Source-bound Python line observations or V8 function counts from a specific capture | A zero count cannot prove absence in production. A relocated V8 file URL can leave evidence unknown. |
| Are runtime conditions met? | Separate deployment, configuration and input evidence | CI keeps `runtime_proven` false for this review. |

Keep `reachable`, `no_path_found`, `unknown` and `unsupported` distinct. The latter two have `is_reachable: null`. A bounded negative result covers only the modeled scope. A CI inventory finding can retain `unsupported` while `reviewed_static_evidence` records a witness and `test_evidence` records a test observation.

[Python](PYTHON_REACHABILITY.md) and [JavaScript](NPM.md) have reusable source readers, target mapping and call analysis. For [first-party TypeScript](NPM.md#typescript-entries-under-node-24), a Node 24 profile follows supported calls into reviewed npm functions. Full TypeScript compilation, framework dispatch and dynamic calls remain limited. [Go call review](GO_CALLS.md) connects a selected main to reviewed functions and concrete methods. [JVM review](JVM_CALLS.md) checks exact overloads on a selected Maven or approved Gradle classpath. [Managed IL review](DOTNET_CALLS.md) binds a path to one NuGet target and its runtime assets.

## Delivery sequence after this sprint

| Order | Work | Acceptance |
| --- | --- | --- |
| 1 | REACH-05 · Build a reproducible review artifact from approved build inputs and published advisory references. Bind it to the repository, revision, target, package instances and source hashes. | Reject stale or mismatched provenance. Keep candidate symbols separate from reviewed targets. Verify a cross-run restore, including V8 file identity. |
| 2 | AI-07 · Rank locally enumerated entry and target candidates in shadow mode. | A controlled comparison shows which suggestions pass independent validation and which remain uncertain. The scanner baseline is identical with the model off, unavailable or misleading. |
| 3 | GO-04 · Model supported Go functions and methods for the selected build, platform and tags. | Distinguish an unused import, a direct call, a transitive call and unresolved interface dispatch. |
| 4 | JVM-02 and DOTNET-02 · Connect Maven or Gradle build outputs to JVM bytecode, then NuGet target resolution to .NET IL. | Overloads and target frameworks retain distinct identities. Reflection, unresolved dispatch and missing artifacts remain explicit gaps. |
| 5 | Check Rust, PHP and Ruby call adapters, the local capability catalog and Linux ARM64 delivery independently. | Publish a capability matrix by feature, fixtures, error counts, supported runtime and platform. |

The [adapter queue](BACKLOG.md#next-language-adapters) includes a [selected Cargo graph](CARGO_BUILD.md) and [reviewed Rust calls](RUST_CALLS.md), followed by [PHP static calls](PHP_CALLS.md) and [Ruby singleton methods](RUBY_CALLS.md). The [JVM checks](JVM_CALLS.md#kotlin-and-scala) also cover Kotlin and Scala bytecode. The [Dart build export](PUB_BUILD.md) supplies main and development paths. [Dart calls](DART_CALLS.md) bind resolved functions to reviewed hosted packages. The [SwiftPM graph](SWIFT_BUILD.md) binds package edges to observed checkout revisions. [Swift compiler calls](SWIFT_CALLS.md) use exact symbols from approved modules. [Mix locks](HEX_LOCK.md) preserve required package parents. [Rebar3](REBAR_LOCK.md) separates lock levels from approved public Hex edges. [Conan graphs](CONAN_BUILD.md) separate host and build packages for C and C++. [vcpkg snapshots](VCPKG_BUILD.md) retain triplets, port revisions and feature dependencies. Keep feature unions separate from compiler configuration. Use synthetic fixtures for engineering checks until approved pilot projects and independent labels are available. Measure each adapter separately.

The [next language work](BACKLOG.md#next-call-analysis-and-ecosystem-work) evaluates optional AI ranking across supported build profiles. Each adapter needs a positive example, an unused or mismatched dependency, an uncertainty case and an independent native or export check. Extend optional ranking only after the underlying evidence can be checked locally.

### Additional languages and verification

The [next registry and language work](BACKLOG.md#registry-identity-and-additional-languages)
starts with [R snapshots](RENV_LOCK.md), [Julia General](JULIA_BUILD.md), [Haskell Cabal plans](CABAL_BUILD.md) and [OCaml opam switches](OPAM_BUILD.md). Each needs exact registry identity,
an independent version or export check and a report that distinguishes a
missing parent from an unreachable function. A private mirror, a local
checkout or a different registry with the same package name must never be
silently treated as the public package.

[Compiled Clojure](JVM_CALLS.md#compiled-clojure) uses exact bytecode
links and keeps dynamic function selection and namespace loading visible.
[Compiled Groovy](JVM_CALLS.md#compiled-groovy) preserves exact overloads,
generated method markers and unresolved dynamic dispatch.
[Erlang](REBAR_LOCK.md#review-compiled-erlang-calls) follows direct calls
to approved Hex applications in selected OTP 27 modules.
[R namespace calls](RENV_LOCK.md#review-r-namespace-calls) connect selected
application sources to reviewed R exports. Keep uncertain dispatch and
lazy arguments visible in the same report.
[Composer patch checks](AUTOFIX.md#composer-patch-updates) verify the
locked graph and one candidate against approved releases, then compare
project tests in isolation. Keep failed checks and remaining affected
copies visible. The [inventory controls](ADAPTER_CHECKS.md#run-the-inventory-checks)
compare accepted versions, unsupported sources and incomplete paths.
Add a positive example and a counterexample for each new input and keep
the native comparison results separate by platform.

### More languages and review evidence

[Managed entry checks](DOTNET_CALLS.md#f-and-visual-basic-entries) cover
F# and Visual Basic alongside C#. [Mix production approvals](HEX_LOCK.md#approve-a-production-selection)
bind public Hex paths to the selected application aliases.
[Elixir calls](HEX_LOCK.md#review-compiled-elixir-calls) follow compiled
functions through that selection. [Julia module calls](JULIA_BUILD.md#review-julia-module-calls)
bind source bytes and method arities to approved General packages.
[GitHub Actions inventory](GITHUB_ACTIONS.md) records each declaration
and checks public releases only for independently approved commits.
[Bioconductor approvals](RENV_LOCK.md#approve-a-bioconductor-release)
separate registry releases and channel indexes from CRAN names in mixed
R graphs. [C and C++ reviews](CPP_CALLS.md) compare approved compiler IR
and ELF relocations for Linux x86-64 host objects.
[Repair priorities](AI_REVIEW.md#compare-repair-proposals) compare
proposals from Python, npm, Cargo, Composer, Bundler, Pub and Yarn Classic with recorded test outcomes.
[Bundler patches](AUTOFIX.md#bundler-patch-updates) require approved gem
archives, two native resolutions and project checks before application.
[Dart Pub patches](AUTOFIX.md#dart-pub-patch-updates) compare every parent
and SDK constraint using an isolated Pub cache and approved package archives.
[Yarn Classic patches](AUTOFIX.md#yarn-classic-patch-updates) check every
selector, including shared transitive requirements, against approved
archives and two frozen offline resolutions before testing the project.
[Haskell IO calls](CABAL_BUILD.md#review-haskell-io-calls) use GHC Core
bindings with exact Cabal executable and library units.
[OCaml calls](OPAM_BUILD.md#review-typed-ocaml-calls) follow typed applications
across explicit opam edges with compiler interface checks.
For each language compare a real
toolchain on authored projects with an offline regression set. Record
the exact input family, missing edges, unsupported calls and test
platforms. A package version alone cannot establish call coverage.

Use the same distinction when comparing proposed repairs. Measure how
often a reviewer can select a compatible candidate, how many original
risks remain and which tests actually ran.

### Further language coverage

The [language queue](BACKLOG.md#compiler-evidence-and-package-coverage)
now covers [Deno v5 selections](DENO_LOCK.md) for approved npm
instances and [approved local advisories](PURL_ADVISORIES.md) for CocoaPods,
CPAN, GitHub commits and LuaRocks. Objective-C and Swift projects can use the
[CocoaPods lock reader](COCOAPODS.md). [Perl snapshots](CARTON.md)
link modules to their approved CPAN distributions. [LuaRocks locks](LUAROCKS.md)
separate runtime, build and test selections. Preserve versions, build selections and
origin. When a public advisory service does not identify a package
unambiguously, disclose the gap and support separately approved, exact
local records. Never map a similarly named package from another registry.

Use compiler output from authored builds to test higher-order calls,
lazy arguments and module boundaries. A reference to a symbol does not
establish that a function runs. Compare every new adapter with an unused
dependency, an unresolvable call and a contradictory export. Extend the
shared CI reports and offline matrix alongside each adapter.

[Gleam on Hex](GLEAM.md) separates shared installation paths from
[compiled Erlang calls](GLEAM.md#review-compiled-gleam-calls). The
[input checks](CI.md#protect-approved-build-inputs) revalidate approved
bytes even if a replacement preserves the file size and modification time.
[Debian status exports](DPKG.md) retain source identities and distinct
binary paths for each architecture. [Alpine exports](APK.md) preserve
subpackage paths and check the approved origin in its release branch.
Do not install packages or run scripts from scanned images.
[Risk verification](CI.md#verify-saved-kev-and-epss-evidence) checks
the original KEV and EPSS snapshots behind saved reports, including
the effect of extra installations on a pull request gate.
[Unresolved call reviews](AI_REVIEW.md#prioritize-unresolved-call-reviews)
use a separate queue for unknown results across languages. Keep unsupported
findings and the original CI decisions visible.

[Zig](ZIG.md) now checks source archives against the selected commit,
native package hash and a separate archive digest. [Crystal Shards](SHARDS.md)
checks production dependencies against approved manifests and selected
Git commits. Both use an approved local advisory catalog.
[Deno call paths](DENO_LOCK.md#review-deno-esm-calls) follow named imports
from reviewed JS and TS entries to approved npm instances.
[WordPress inventories](WORDPRESS.md) distinguish public plugin releases
from themes with the same slug, even for inactive installations.
[Lua call paths](LUAROCKS.md#review-runtime-calls) connect literal
imports to reviewed exports of approved runtime rocks. Add independent
validation of saved Lua call evidence before enabling ranking.
The [next language work](BACKLOG.md#additional-languages-and-dependency-paths)
connects sbt runtime classpaths to JVM checks and extends Perl inventory
support with reviewed calls. Each profile needs a conflicting or unused
dependency case alongside a confirmed path.

### Optional AI in shadow mode

[Compare recorded calls across CI jobs](AI_REVIEW.md#compare-call-reviews-across-ci-runs)
in one offline queue. Keep each scan result visible, including runs with
no eligible paths. Recompute the original policy and validate KEV and EPSS
metadata before offering a comparison.

The development CLI supports an offline preview and one opt-in comparison for reviewed Python and npm evidence and [reviewed build adapters](AI_REVIEW.md#rank-build-witnesses). The [offline priority checks](AI_REVIEW.md#compare-priorities-offline) separate incorrect suggestions, invalid responses and abstentions. Measure reviewer time, provider cost and acceptance on a held-out pilot before changing prioritization defaults.

1. Enumerate bounded candidate IDs locally from approved metadata, existing entry points and versioned symbols. Treat every input as untrusted.
2. Default to no model. Preview the exact outgoing fields. Use opaque IDs and structured features for ranking. Semantic source review needs a separately approved local model or an explicit source-sharing policy.
3. Accept only known candidate and evidence IDs, abstention and an allowed next check. Cap requests, tokens, cost and elapsed time. Record model, policy and input fingerprint. Give the model no repository write access or command execution.
4. Recheck the version, installation, artifact hash, source location, symbol, advisory mapping and supported edges locally. Reject fabricated IDs, unrelated functions and ambiguous mappings.
5. Write suggestions separately. Keep the original reports, policy, exit codes and draft decisions unchanged on every provider outcome. Compare incremental validated paths, invalid suggestions, missed candidates, latency, cost and reviewer time on held-out examples.

## Adoption and release criteria

Use the [capability matrix](CAPABILITIES.md) to select inputs and the
[authored adapter checks](ADAPTER_CHECKS.md) to track regressions per
language. Keep these checks separate from the independent pilot.

Start read-only in 3–5 approved projects with independently labeled cases. Report errors, correct conclusions, unknowns, unsupported inputs and skipped cases with denominators per language. Compare cold and warm runs, time to first useful report and p95 duration. Compare attempted, rejected, verified, drafted, accepted and reverted repairs, including remaining affected copies.

A real draft pilot must demonstrate repeat-run deduplication, rejection of a stale base, read-only fork behavior and recovery from a failing test. Require zero false closures in the regression set. The [delivery process](DELIVERY.md) separates branch checks, integration, release tags, PyPI, npm and digest-pinned container availability. Verify each channel independently before recommending it.

The [original engineering ledger](IMPLEMENTATION_STATUS.md) tracks the ten longer-term analysis requirements. Its older paths and measurements are historical. The [Sprint 1 archive](SPRINT_01.md) preserves prior work and the full queue at the baseline revision.
