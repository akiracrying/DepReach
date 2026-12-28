# DepReach capabilities

Development CLI capabilities. A dependency path does not establish a function call. Static calls alone cannot establish runtime behavior or exploitability.

Use `depreach capabilities ID` for one entry. Use `--calls` for reviewed call adapters.
Repair support varies by input. A proposed change still needs verification.

See [adapter checks](ADAPTER_CHECKS.md) for reproducible controls and their limitations.

| ID | Input | Dependency paths | Call review | Repair |
| --- | --- | --- | --- | --- |
| github-actions | [GitHub Actions](GITHUB_ACTIONS.md) · `.github/workflows/*.yml`, `.github/workflows/*.yaml`, `action.yml`, `action.yaml` | Direct declarations in workflow steps, reusable workflow jobs and composite actions | Unavailable | Unavailable |
| python | [Python pins](PYTHON_REACHABILITY.md) · `requirements.txt`, `requirements-*.txt` | Exact pins. A sibling requirements.in and release metadata can bind roots for requirements.txt. | Direct synchronous functions from an explicit application entry | Eligible pin replacements and selected wheel hash updates |
| npm | [JavaScript and TypeScript with npm](NPM.md) · `package-lock.json`, `npm-shrinkwrap.json` | Lock v2/v3 installation paths with package.json, parents, peer and platform constraints | Direct and constructor calls to reviewed JavaScript targets, including supported Node 24 TypeScript entries | Selected lock updates with compatible ranges and checked dependency edges |
| go | [Go build](GO_CALLS.md) · `go-deps.json` | Package import paths for one build and module selection | Direct functions and supported concrete methods from main | Unavailable |
| jvm | [JVM with Maven](JVM_CALLS.md) · `maven-deps.json` | Maven dependency tree with separate package occurrences | Selected JVM main to reviewed methods in Java, Kotlin, Scala, Clojure or Groovy bytecode | Unavailable |
| dotnet | [.NET restore](DOTNET_CALLS.md) · `project.assets.json` | NuGet assets by framework and runtime target | Managed entry token to approved assembly methods in C#, F# and Visual Basic builds | Unavailable |
| rust | [Rust with Cargo](RUST_CALLS.md) · `Cargo.lock` | Lock v3/v4 edges. Approved filtered metadata adds aliases and dependency scopes. | Direct functions from main in single-file crates with approved compiler features | Separate version and checksum update with Cargo.toml and matching index data |
| php | [PHP with Composer](PHP_CALLS.md) · `composer.lock` | Recorded package edges. A consistent composer.json can bind direct dependencies. | Static PSR-4 calls from a reviewed public method | One locked patch with approved ZIPs, offline Composer resolution and isolated project checks |
| ruby | [Ruby with Bundler](RUBY_CALLS.md) · `Gemfile.lock` | Declared roots and recorded gem dependencies | Explicit singleton methods in reviewed classes or modules | One locked patch with checksummed gems, offline RubyGems resolution and isolated project checks |
| uv | [Python with uv](AUTOFIX.md) · `uv.lock` | Recorded edges, groups and extras with pyproject.toml | Unavailable | Targeted offline update with a trusted uv executable, cache and release snapshot |
| poetry | [Python with Poetry](CI.md) · `poetry.lock` | Versioned entries by group and marker | Unavailable | Unavailable |
| pipenv | [Python with Pipenv](CI.md) · `Pipfile.lock` | Exact index pins by group and marker | Unavailable | Unavailable |
| pip-inspect | [Installed Python environment](CI.md) · `pip-inspect.json` | Requested roots and dependencies evaluated against the exported environment | Unavailable | Unavailable |
| pnpm | [JavaScript with pnpm](AUTOFIX.md) · `pnpm-lock.yaml` | Lock v9 importers, versioned snapshots and peer contexts | Unavailable | One shared version in an eligible single-project lock with package.json |
| yarn | [JavaScript with Yarn](CI.md) · `yarn.lock` | Classic or modern resolutions with package.json for direct dependencies | Unavailable | One Classic patch with approved npm archives, offline Yarn resolution and isolated project checks |
| bun | [JavaScript with Bun](CI.md) · `bun.lock` | Text lock v1 with separate registry copies and recorded parent paths | Unavailable | Unavailable |
| gomod | [Go module declarations](AUTOFIX.md) · `go.mod` | Direct requirements and recorded indirect versions | Unavailable | One eligible requirement with go.sum and approved module data |
| maven | [Maven declarations](AUTOFIX.md) · `pom.xml` | Direct dependencies, simple local properties and managed versions | Unavailable | Single patch update in a supported JAR tree with a trusted local Maven repository |
| gradle | [JVM with Gradle](GRADLE_BUILD.md) · `gradle.lockfile` | Locked Maven coordinates by configuration and optional approved runtimeClasspath paths | Selected JVM main to reviewed methods on the ordered Gradle classpath, including Clojure and Groovy | Unavailable |
| nuget | [NuGet lock](AUTOFIX.md) · `packages.lock.json` | Direct and transitive lock edges by target | Unavailable | One .NET 8 C# patch update with a v1 lock and trusted local NuGet feed |
| msbuild | [NuGet project references](CI.md) · `*.csproj`, `*.fsproj`, `*.vbproj` | Unconditional direct PackageReference entries with exact bracketed versions | Unavailable | Unavailable |
| packages-config | [Legacy NuGet](CI.md) · `packages.config` | Version declarations by target framework | Unavailable | Unavailable |
| conan | [C and C++ · Conan](CONAN_BUILD.md) · `conan.lock` | Direct and transitive paths for approved ConanCenter host and build binaries | Direct Clang calls to reviewed C and C++ linker symbols in host packages | Unavailable |
| vcpkg | [C and C++ · vcpkg](VCPKG_BUILD.md) · `vcpkg.json` | Direct and transitive paths for approved installations by triplet, port revision and features | Direct Clang calls to reviewed C and C++ linker symbols in installed ports | Unavailable |
| hex | [Elixir and Erlang · Hex](HEX_LOCK.md) · `mix.lock` | Public Hex pins with required parents, plus production paths for an approved Mix selection | Direct Elixir calls from an exported entry to a reviewed module, function and arity | Unavailable |
| gleam | [Gleam · Hex](GLEAM.md) · `manifest.toml` | Approved Hex releases, checksums and paths across main and development roots | Direct calls from main/0 in approved Gleam 1.19.2 modules compiled for Erlang/OTP 27 | Unavailable |
| rebar | [Erlang · Rebar3](REBAR_LOCK.md) · `rebar.lock` | Level-zero roots and optional approved dependency paths for public Hex packages | Direct local and remote calls from an exported Erlang function to a reviewed module, function and arity | Unavailable |
| renv | [R · renv](RENV_LOCK.md) · `renv.lock` | CRAN and approved Bioconductor versions, recorded parents and paths from reviewed roots | Direct R namespace and local calls to reviewed CRAN and Bioconductor exports | Unavailable |
| julia | [Julia · Pkg](JULIA_BUILD.md) · `Manifest.toml` | Direct project roots and required edges for approved General UUIDs and source trees | Direct local and imported module calls to reviewed exported methods by arity | Unavailable |
| cabal | [Haskell · Cabal](CABAL_BUILD.md) · `cabal-plan.json` | Hackage units, local roots and separate setup, tool, library, test and benchmark paths | Direct IO calls from Main.main to reviewed Haskell functions in approved Cabal units | Unavailable |
| deno | [Deno · npm](DENO_LOCK.md) · `deno.lock` | Version 5 locks with approved npm roots, required edges, aliases and peer identities | Direct ESM calls from one JavaScript or TypeScript entry to reviewed npm functions | Unavailable |
| shards | [Crystal · Shards](SHARDS.md) · `shard.lock` | Exact GitHub commits with production links from approved Shards manifests | Unavailable | Unavailable |
| zig | [Zig](ZIG.md) · `build.zig.zon` | Approved GitHub commits, content hashes, dependency aliases and selected lazy edges | Unavailable | Unavailable |
| luarocks | [Lua · LuaRocks](LUAROCKS.md) · `luarocks.lock` | Exact public revisions with approved roots and requirements in runtime, build and test scopes | Direct Lua calls to named exports of approved runtime modules | Unavailable |
| carton | [Perl · Carton](CARTON.md) · `cpanfile.snapshot` | Approved CPAN authors and distributions linked by module requirements | Unavailable | Unavailable |
| cocoapods | [Objective-C and Swift · CocoaPods](COCOAPODS.md) · `Podfile.lock` | Approved public specs, subspecs, root constraints and dependency paths | Unavailable | Unavailable |
| purl | [CocoaPods, CPAN, GitHub commits and LuaRocks](PURL_ADVISORIES.md) · `purl-inventory.json` | Approved CycloneDX components and links with exact registry and release matches | Unavailable | Unavailable |
| wordpress | [WordPress · plugins and themes](WORDPRESS.md) · `wordpress-inventory.json` | Approved WordPress.org extensions, activation states and same-kind dependency paths | Unavailable | Unavailable |
| apk | [Alpine Linux · apk](APK.md) · `apk-installed` | Approved installed subpackages, concrete dependencies and Alpine source advisories by release | Unavailable | Unavailable |
| dpkg | [Debian · dpkg](DPKG.md) · `dpkg-status` | Approved installed binaries, multiarch dependency paths and release-specific Debian source advisories | Unavailable | Unavailable |
| opam | [OCaml · opam](OPAM_BUILD.md) · `opam-switch.export` | Approved switch roots, public versions, compiler selections and optional reviewed edges | Direct typed OCaml applications from the Main initializer through approved switch packages | Unavailable |
| pub | [Dart and Flutter](DART_CALLS.md) · `pubspec.lock` | Direct hosted pins and optional selected main and development paths | Dart main to reviewed top-level functions in hosted packages | One Dart-only patch with approved pub.dev archives, offline Pub resolution and isolated project checks |
| swift | [Swift Package Manager](SWIFT_CALLS.md) · `Package.resolved` | Formats 1 to 3 with GitHub HTTPS releases and optional reviewed package paths | Direct Swift SIL calls from an approved entry to exact compiled symbols | Unavailable |
| spdx | [SPDX](CI.md) · `spdx.json`, `*.spdx.json` | Versioned package URLs and explicit dependency relationships | Unavailable | Unavailable |
| cyclonedx | [CycloneDX](CI.md) · `cyclonedx.json`, `*.cdx.json`, `*.cyclonedx.json` | Versioned package URLs and recorded dependency references | Unavailable | Unavailable |
| sbom | [SBOM format detection](CI.md) · `sbom.json`, `*.sbom.json`, `bom.json` | SPDX or CycloneDX paths according to the document format | Unavailable | Unavailable |

## Requirements and limits

### github-actions

Dedicated --github-actions scan. Use --actions-releases and OSV data for approved public versions.

Mutable refs and unapproved commits do not establish releases. Job execution is unknown.

### python

Approved wheels and Python source

Flat pins do not establish parents. Dynamic binding and hashed pins limit call review.

Review options · `--python-entrypoint` `--python-reviewed-targets` `--python-wheel-cache`

### npm

Verified npm tarballs and the selected application sources

Shrinkwrap takes precedence. No TypeScript transforms, TSX, compiler aliases or dependency type stripping.

Python extra · `depreach[node]`

Review options · `--npm-entry-file` `--npm-reviewed-targets` `--npm-archive-cache` `--npm-typescript`

### go

Go 1.24+ producer with matching target, tags and typed capture

Interface calls and initialization remain limited. The typed capture excludes cgo.

Review options · `--go-calls` `--go-reviewed-targets`

### jvm

Java 8 to 21 target and approved classpath JARs

Reflection and unresolved dispatch can leave gaps. Gradle uses its own approved classpath export.

Review options · `--jvm-jars` `--jvm-reviewed-targets`

### dotnet

.NET 8 SDK capture from matching runtime DLLs

Only one selected target is reviewed. Indirect calls can leave gaps.

Review options · `--dotnet-il` `--dotnet-reviewed-targets`

### rust

Single local root, crates.io selection and approved Rust sources

Metadata features can be a union. Macro expansion and implicit dispatch can leave gaps.

Python extra · `depreach[rust]`

Review options · `--cargo-metadata` `--cargo-build` `--rust-reviewed-targets` `--rust-sources`

### php

Production PSR-4 mapping, approved class files and source revisions

Dynamic loading, inheritance and platform requirements can leave gaps.

Python extra · `depreach[php]`

Review options · `--php-sources` `--php-reviewed-targets`

### ruby

One pure Ruby platform, RubyGems.org releases and approved definitions

Multiple platforms block review. Dynamic dispatch and runtime patches can change the result.

Python extra · `depreach[ruby]`

Review options · `--ruby-sources` `--ruby-reviewed-targets`

### uv

Selected Python marker environment

Unresolved markers and ambiguous versions can leave gaps.

### poetry

Static input only

No parent edges. Optional dependencies may be inactive.

### pipenv

Static input only

No parent edges. Local and VCS entries remain unresolved.

### pip-inspect

Saved pip inspect report

A package without established root evidence can remain unconnected.

### pnpm

Static input only

Unresolved workspace references and peers can leave gaps.

### yarn

Static input only

Local sources and unresolved peers can leave gaps.

### bun

Static input only

Binary bun.lockb is unsupported.

### gomod

Static input only

Minimum versions do not select a build. A standalone go.sum cannot establish a graph.

### maven

Static input only

Parent inheritance, imported BOMs and mediation can change the selected versions.

### gradle

Gradle 9.3.1 export, build receipt, exact JARs and schema 2 JVM catalog

A lock alone cannot establish parents. Gaps or changed JARs prevent method review.

Review options · `--gradle-graph` `--gradle-build` `--jvm-jars` `--jvm-reviewed-targets`

### nuget

Static input only

Inventory does not validate all version ranges or identify loaded DLLs.

### msbuild

Static input only

No MSBuild evaluation. A sibling packages.lock.json takes precedence.

### packages-config

Static input only

No parent edges. Listed packages can be transitive.

### conan

Requires --conan-graph and --conan-build for one Conan 2 selection

Only approved Linux x86-64 host objects. Indirect calls and branches leave gaps.

Review options · `--conan-graph` `--conan-build` `--cpp-objects` `--cpp-reviewed-targets`

### vcpkg

Requires --vcpkg-status and --vcpkg-build for one completed installation and OSV data

Only approved x64-linux objects with an installed ABI. Indirect calls and branches leave gaps.

Review options · `--vcpkg-status` `--vcpkg-build` `--cpp-objects` `--cpp-reviewed-targets`

### hex

Optional --mix-build approval binds mix.exs and mix.lock. Calls require selected OTP 27 BEAM modules.

Optional or private links, generated functions and dynamic protocol dispatch can leave gaps.

Review options · `--mix-build` `--elixir-beams` `--elixir-reviewed-targets`

### gleam

Use --gleam-build with gleam.toml and the lowercase manifest.toml for public matching

The lock omits transitive constraints. Calls exclude JavaScript, dev-only owners and undeclared links.

Review options · `--gleam-build` `--gleam-beams` `--gleam-reviewed-targets`

### rebar

Optional --rebar-build approval for public Hex matching. Calls require selected OTP 27 BEAM modules.

A lock omits registry identity. Dynamic calls and missing modules can leave the target unresolved.

Review options · `--rebar-build` `--erlang-beams` `--erlang-reviewed-targets`

### renv

Use --renv-build for roots and schema 2 for Bioconductor. Calls require an external R 4.5 parse export.

Lazy arguments, dynamic dispatch and missing namespace bindings can leave calls unresolved.

Review options · `--renv-build` `--r-sources` `--r-calls` `--r-reviewed-targets`

### julia

OSV data, Project.toml and --julia-build for public matching. Calls require a Julia 1.13.5 parser export.

Typed dispatch, macros and rebinding can leave gaps. A manifest alone supplies counts.

Review options · `--julia-build` `--julia-sources` `--julia-calls` `--julia-reviewed-targets`

### cabal

OSV data and --cabal-build for a plan. Calls require an external GHC 9.10.3 Core export.

Pre-existing compiler units are excluded. Without approval only aggregate counts are available.

Review options · `--cabal-build` `--haskell-calls` `--haskell-reviewed-targets`

### deno

Use --deno-build for approved npm instances. Calls require Deno 2.9.10 source evidence.

Counts only without approval. JSR, remote modules and optional links are outside this graph.

Python extra · `depreach[node]`

Review options · `--deno-build` `--deno-sources` `--deno-reviewed-targets`

### shards

Use --shards-build with --offline --purl-advisories. No Crystal installation required.

A lock alone supplies counts. Local paths and development dependencies cannot establish production paths.

### zig

Use --zig-build and --zig-archives with --offline --purl-advisories. No Zig installation required.

Counts only without approval. Local paths, unselected lazy dependencies and unapproved origins leave gaps.

### luarocks

Use --luarocks-build with --offline --purl-advisories. No Lua installation required.

Counts only without approval. The lock alone supplies neither parent links nor registry provenance.

Review options · `--luarocks-build` `--purl-advisories` `--lua-sources` `--lua-reviewed-targets`

### carton

Use --carton-build with --offline --purl-advisories. No Perl installation required.

Counts only without approval. The snapshot alone cannot establish roots or core modules.

### cocoapods

Use --cocoapods-build with --offline --purl-advisories. No Ruby or Xcode required.

Counts only without approval. Local, private and external sources are excluded.

### purl

Use --purl-build with --offline --purl-advisories and an independent catalog.

Counts only without approval. Absent catalog entries leave coverage incomplete.

### wordpress

Use --wordpress-build and OSV data. No site access or PHP interpreter required.

Counts only without approval. Inactive installations are checked. Runtime use is unknown.

### apk

Use --apk-build and OSV data. No package manager, container engine or running image required.

Counts only without approval. Virtual providers and uncertain choices leave gaps.

### dpkg

Use --dpkg-build and OSV data. No package manager or live host database required.

Counts only without approval. Matching a source cannot prove affected code in a binary.

### opam

OSV data and --opam-build for public matching. Calls require an external OCaml 5.4 typed export.

Pins are excluded. Switch roots cannot establish application use. Counts only without approval.

Review options · `--opam-build` `--ocaml-calls` `--ocaml-reviewed-targets`

### pub

Approved pub export, Dart 3.14.5 analyzer capture and source snapshot

A lock alone lacks transitive parents. Dynamic dispatch and Flutter callbacks leave gaps.

Review options · `--pub-deps` `--pub-build` `--dart-calls` `--dart-sources` `--dart-reviewed-targets`

### swift

Approved SwiftPM graph, observed checkout revisions and raw Swift compiler output

A lock alone lacks parents. Branch-only pins, indirect calls and unselected modules leave gaps.

Review options · `--swift-deps` `--swift-build` `--swift-sil` `--swift-reviewed-targets`

### spdx

SPDX 2.2 or 2.3 JSON, including GitHub exports

Containment does not establish a dependency edge. External references are not followed.

### cyclonedx

CycloneDX JSON

Missing component references or an unknown root leave gaps.

### sbom

SPDX or CycloneDX JSON

Conflicting formats are rejected. An export alone cannot establish call paths.
