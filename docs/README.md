# DepReach documentation

[Quick start](../README.md) · [Supported inputs and features](CAPABILITIES.md) · [Release notes](releases/)

## Set up a scan

| Goal | Guide |
| --- | --- |
| Connect a coding agent or install manually | [GitHub Actions quick start](../README.md#set-up-github-actions-with-a-coding-agent) |
| Block a release and test updates daily | [Zero-Config Autopilot](AUTOPILOT.md) · [Release workflow example](AUTOPILOT.md#block-a-release) |
| Gate only new findings or monitor multiple services | [Choose a workflow](START.md#choose-a-github-workflow) · [Independent services](CI.md#independent-services-in-one-repository) |
| Integrate with GitLab or another runner | [GitLab CI](CI.md#gitlab-and-other-runners) · [Container image](CONTAINER.md) |
| Run on a workstation | [Local scans and Python API](USAGE.md) · [Node launcher](NPM_CLI.md) · [Offline demo](START.md#try-an-offline-example) |
| Prepare a restricted runner | [Tested builds](PREVIEW.md) · [Offline installation](OFFLINE.md) · [Transfer one ZIP](OFFLINE.md#transfer-one-zip) |

## Investigate a finding

1. **Find each affected copy.** Open `index.html` from the scan artifact.
   Check its [dependency path and coverage](CI.md#policies-and-artifacts)
   before choosing a parent package to update. [Compare reports across services](CI.md#compare-saved-reports-across-services)
   if several teams share the package.
2. **Check the evidence.** A dependency path explains why a package is present.
   [Application calls](AUTOPILOT.md#automatic-application-calls) help identify
   where code uses it. For a specific function, follow the
   [reviewed build guide](CI.md#attach-reviewed-evidence). Even a matching
   static path cannot establish runtime exploitability.
3. **Prioritize work.** Review [known exploitation and EPSS scores](CI.md#prioritize-findings-with-kev-and-epss),
   inspect the [agent brief](AUTOPILOT.md#what-to-do-with-the-result), or
   [compare proposed fixes](AI_REVIEW.md#compare-repair-proposals).
   [AI review](AI_REVIEW.md) is optional and leaves the scan verdict intact.
4. **Verify the change.** [Check version constraints](AUTOFIX.md#verified-proposals),
   [compare tests before and after](AUTOFIX.md#test-the-project-before-writing),
   then [review the draft PR](AUTOFIX.md#delivery-to-a-draft-pull-request).
   Rescan after merging and check every affected installation.

### When a fix is unavailable

[Record a temporary mitigation](AUTOFIX.md#when-there-is-no-verified-update)
with an owner and review date. For a feature you can safely restrict,
[test an approved flag change](AUTOFIX.md#disable-one-reviewed-feature-flag).
Keep the finding open. [Monitor the saved inventory](CI.md#generate-a-monitor)
for an update or [fail CI on an overdue review](CI.md#stop-ci-on-a-change).

## Find your ecosystem

The [capability matrix](CAPABILITIES.md) lists supported files, dependency paths,
call analysis and repairs separately. Coverage depends on the available evidence.

| Project | Selected guides |
| --- | --- |
| Python | [Trace pins](AUTOFIX.md#trace-python-pins) · [Installed versions](CI.md#installed-python-versions) · [Call paths](PYTHON_REACHABILITY.md) · [uv updates](AUTOFIX.md#offline-uv-lock-updates) |
| JavaScript and TypeScript | [npm and TypeScript](NPM.md) · [pnpm](CI.md#shared-versions-in-pnpm-workspaces) · [Yarn](AUTOFIX.md#yarn-classic-patch-updates) · [Bun](CI.md#bun-dependency-paths) · [Deno](DENO_LOCK.md) |
| Go | [Build imports](CI.md#go-package-imports) · [Call paths](GO_CALLS.md) · [Go updates](AUTOFIX.md#update-one-go-requirement) |
| JVM and .NET | [Maven and NuGet exports](CI.md#maven-and-nuget-build-exports) · [Gradle](GRADLE_BUILD.md) · [JVM calls](JVM_CALLS.md) · [Managed calls](DOTNET_CALLS.md) |
| Rust, C and C++ | [Cargo](CARGO_BUILD.md) · [Rust calls](RUST_CALLS.md) · [Conan](CONAN_BUILD.md) · [vcpkg](VCPKG_BUILD.md) · [Clang calls](CPP_CALLS.md) |
| PHP and Ruby | [Composer](PHP_CALLS.md) · [WordPress](WORDPRESS.md) · [Bundler](RUBY_CALLS.md) |
| Mobile | [Pub](PUB_BUILD.md) · [Dart calls](DART_CALLS.md) · [CocoaPods](COCOAPODS.md) · [SwiftPM](SWIFT_BUILD.md) · [Swift calls](SWIFT_CALLS.md) |
| BEAM | [Elixir and Erlang](HEX_LOCK.md) · [Rebar3](REBAR_LOCK.md) · [Gleam](GLEAM.md) |
| Other languages | [R](RENV_LOCK.md) · [Julia](JULIA_BUILD.md) · [Haskell](CABAL_BUILD.md) · [OCaml](OPAM_BUILD.md) · [Perl](CARTON.md) · [Crystal](SHARDS.md) · [Zig](ZIG.md) · [Lua](LUAROCKS.md) |
| Infrastructure | [GitHub Actions](GITHUB_ACTIONS.md) · [Debian](DPKG.md) · [Alpine](APK.md) · [Package URL advisories](PURL_ADVISORIES.md) |

## Development

- [Verify a checkout](USAGE.md#verification) · [Adapter checks](ADAPTER_CHECKS.md) · [Evaluation corpus](EVALUATION.md)
- [Product roadmap](ROADMAP.md) · [Engineering backlog](BACKLOG.md) · [Delivery and releases](DELIVERY.md)
