# AutoFix preview

Use the development checkout with `pip install -e ".[dev,node]"`. The first
iteration reads a saved DepReach findings array and produces a **review plan**.
It does not contact a registry, run project commands, edit packages, open PRs
or mark findings resolved. AI credentials are unnecessary.

## Maven and NuGet review plans

Run `depreach ci . -o reports/build-review` or replay a saved findings
array with `depreach fix --dry-run -i reports/build-review/findings.json
-o reports/review-plan.json`. Look at each action's `instances`.
For a [build export](CI.md#maven-and-nuget-build-exports), `root_dependency`
is the first dependency on a validated path. A transitive package may have
other parents. Check `review_other_parents` and the original graph. Review
each Maven scope and each NuGet framework or runtime separately. A broken
path, a missing context, or a declaration alone leaves the relationship
unknown. A Maven occurrence that needs a sibling ordinal beyond the first
also stays unknown because the path alone cannot establish that ordering.

A version hint requires a plain package identity and a newer numeric
release with one to four parts. The plan compares the installed version
in its ecosystem, including supported prereleases. Every finding for a
native-equivalent installed version in the plan must support one identical
release spelling. An existing finding on an equivalent target blocks that
hint, including `1.2.4.Final` in Maven and `1.2.4.0` for NuGet `1.2.4`.
The source can omit hints. Only supplied evidence is compared.

CI plans are per input. A replay over the combined findings can also
detect conflicting advice across inputs. Neither checks the registry,
modifies project files nor proves compatibility. Review the direct
dependency, resolve in a trusted build, run tests, refresh the export
and rescan. The risk remains open until reassessed.

## Yarn Classic patch updates

Use this profile for one direct or transitive npm update in a single
`yarn.lock` v1 project. Start in a trusted job with a clean checkout and
protected inputs outside the project and reports. The ordinary Yarn
inventory works without Node or Yarn. This separate preview uses both.

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json \
  --yarn-releases /trusted/releases.json --yarn-archives /trusted/archives \
  --yarn-node /opt/node/bin/node --yarn-cli /opt/yarn/lib/cli.js \
  --require-complete -o /reports/preview
```

Use absolute paths to a trusted Node 22 or 24 executable and the original
`lib/cli.js` from Yarn 1.22.22. The CLI file must have SHA-256
`443ed69e76443b89afddccfc9faec1ff16eb5e500979cc079c696dec4c3d94ee`.
Use a private system temporary directory outside any project, with no
ancestor Node install, lock or package manager configuration. The project
also needs its own top-level directory without an ancestor `package.json`,
`yarn.lock`, `.npmrc` or Yarn configuration. Classic can select a parent
workspace even when the child directory has its own lock.

Approve every locked release plus the single proposed release independently.
For a direct dependency with no children, replace both placeholders in
this example with the lowercase SHA-256 of the corresponding public tarball.
For a shared dependency, include every parent and the rest of the graph.

```json
{
  "format": "depreach.yarn.releases",
  "schema_version": 1,
  "registry": "https://registry.npmjs.org",
  "releases": [
    {"name": "demo", "version": "1.0.0", "sha256": "<approved original digest>"},
    {"name": "demo", "version": "1.0.1", "sha256": "<approved candidate digest>"}
  ]
}
```

Store just those files as `<sha256>.tgz`. DepReach reads ordinary USTAR
files under `package/` without extracting them. Each archive can contain
up to 4,096 entries, 16 MiB compressed and 32 MiB expanded. Each total
is capped at 128 MiB. Keep each `package.json` within 128 KiB and archive
manifests within 4 MiB combined. Links, executable files, nested packages,
install hooks, bundled dependencies and native artifacts are unsupported.

### What the Yarn checks establish

- Require `name`, `version` and production `dependencies` in the root
  `package.json`. Use simple unscoped names matching `[a-z][a-z0-9-]{0,62}`
  and stable numeric `x.y.z` versions with at most six digits per part.
  Exact pins, caret and tilde ranges need all three parts. The candidate must
  be a higher patch with the same major and minor and unchanged dependencies.
- Check the entire acyclic graph, up to 128 distinct names and 1,024 edges.
  Every selector must point to the sole selected version for its name.
  For instance, `^1.0.0` and `~1.0.0` allow `1.0.1` together. An exact
  `1.0.0` from either parent blocks that update. Root development
  dependencies, workspaces, aliases, peers, optional or platform-dependent
  packages, local overrides and competing locks require manual review.
  Keep homepage and repository fields simple. Use HTTP or HTTPS addresses
  without credentials, ports or query strings. The parser also accepts
  `git+https` repositories. It rejects ambiguous URL shorthands.
- Require canonical Classic entries with public `registry.yarnpkg.com` or
  `registry.npmjs.org` HTTPS URLs and SHA-512 integrity. Verify the optional
  legacy SHA-1 fragment for compatibility. Trust comes from independent
  SHA-256 approvals. Preserve grouped selectors, the registry and line endings.
- Reconstruct each selection with disposable names and inert generated
  archives in a fresh [offline mirror](https://classic.yarnpkg.com/blog/2016/11/24/offline-mirror/).
  Run [Yarn install](https://classic.yarnpkg.com/en/docs/cli/install)
  offline with a frozen lock, scripts and binary links disabled. Compare
  the installed metadata, selected versions and all parent requirements.
  The original archives and application code stay outside this step.
- Reparse the proposed bytes, rebuild every component reference and edge
  and rescan all packages against the same OSV snapshot. Inspect
  `project-0001/proposal.json` for `yarn_graph`, tool hashes, checked
  parents, removed and remaining advisories. The project summary binds
  parent-specific ranges, archive and tool identities in
  `yarn_resolution_sha256`. Keep the original CI artifacts protected.
  A missing fix leaves the
  finding open. This inventory provides no call or runtime evidence.

Repeat with a fresh output directory and `--verify-image` set to a trusted
local image digest. Provide an offline install and your project's tests
with their required dependencies in the image. The anonymous mirror checks dependency
selection only. Add `--apply` to request a write after both original and
updated project checks pass, inputs are revalidated and the original CI
policy permits it. Only `yarn.lock` changes. Run a fresh scan after applying.

## Dart Pub patch updates

Use a dedicated CI job for one direct or transitive patch in a Dart
application. Supply the root `pubspec.yaml` and `pubspec.lock`. Keep the
trusted Dart SDK, local OSV snapshot, approved release list and archives
outside the project and reports. Use absolute paths. Start with a preview.

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json \
  --pub-dart /opt/dart-sdk/bin/dart --pub-releases /trusted/pub.json \
  --pub-archives /trusted/archives -o /reports/preview
```

Use an independently approved SHA-256 for each locked release and the
replacement. The two hashes below are placeholders for a single direct
dependency. A transitive repair also needs the archives of all parents.

```json
{
  "schema": 1,
  "registry": "https://pub.dev",
  "packages": [
    {"name": "leaf", "version": "1.2.0", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
    {"name": "leaf", "version": "1.2.1", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
  ]
}
```

Place exactly one `<sha256>.tar.gz` per release in `/trusted/archives`.
The reader checks the digest and inspects a bounded USTAR archive in
memory. It reads dependency metadata from the root `pubspec.yaml`.
Links, special entries, ambiguous paths and package hooks block the
repair. Use at most 256 records, 16 MiB per archive, 32 MiB expanded per
package, 128 MiB total expanded data and 4 MiB total manifest data.

The supported profile requires public `https://pub.dev` hosted packages
with SHA-256, main dependencies only and stable numeric `x.y.z` versions.
Use literal requirements such as `1.2.0`, `^1.2.0` or `>=1.2.0 <2.0.0`.
Declare `environment.sdk` with a Dart 3 or later lower bound. Keep
dependencies in the standard mapping form. Development dependencies,
Flutter, SDK dependencies, workspaces, path and Git sources, overrides,
hooks, executables and unknown manifest fields block this profile.
The graph allows up to 128 packages and 1,024 requirements, including
direct dependencies. Every package must be connected and acyclic.

DepReach compares every incoming requirement against both versions.
For example, if one parent accepts `^1.2.0` and a second requires
`1.2.0` exactly, the proposal for `1.2.1` is blocked. Changes to a
package's requirements or SDK range also block the repair. The replacement
must stay on the installed major and minor branch. Only the selected
version and digest may change in the original lock bytes.

The resolver checks both selections with a trusted stable SDK (tested
with Dart 3.14.5). It gives Pub synthetic names and validated metadata in
a fresh home and cache. No project or package code is supplied. It runs
`dart pub get --offline --no-example` then compares `dart pub deps --json`
with all expected versions, hashes, scopes and links. The latter command
lacks an offline flag and runs with a closed loopback proxy. For enforced
network isolation, run the job on a network-restricted worker.

Inspect `project-0001/proposal.json` for `pub_graph`, the SDK constraint,
tool hashes, the number of incoming requirements and the whole-lock rescan.
The ordinary inventory remains partial. A lock alone cannot establish
transitive paths. Use a separate [approved graph](PUB_BUILD.md) or
[call review](DART_CALLS.md) for those questions. Keep unresolved findings
open even when a different package has an approved replacement.

Repeat with `--verify-image sha256:<local-image-id>` and a fresh output
directory to run the same checks before and after the proposed change.
Use a trusted local image provisioned with the required offline test inputs.
Add `--apply` only in a dedicated write job. Both snapshots must pass,
the policy must permit the change and all inputs must still match. Run
the normal build and scan again after applying. Optional
[repair ranking](AI_REVIEW.md#compare-repair-proposals) cannot authorize a write.

## Bundler patch updates

Start with `depreach ci work -o reports/inventory`. A RubyGems finding
can include a fixed release on the installed major and minor branch.
Check `project-0001/plan.json` for direct or transitive paths and
other parents. A missing fix leaves the risk open. The ordinary scan
needs no Ruby executable.

Use a dedicated offline job to check one direct or transitive update
in a single root `Gemfile.lock`. Keep the approved Ruby interpreter,
OSV snapshot, release list and archives outside the project and reports.
Use absolute paths and provision the toolchain separately from the checkout.

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json \
  --gem-ruby /usr/bin/ruby --gem-releases /trusted/gems.json \
  --gem-archives /trusted/archives -o /reports/preview
```

The approved list includes every locked version and the proposed
replacement. Use independently verified digests. Both hashes below
are placeholders for an example with a single direct dependency.

```json
{
  "schema_version": 1,
  "packages": [
    {"name": "leaf", "version": "1.2.0", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
    {"name": "leaf", "version": "1.2.1", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
  ]
}
```

Keep exactly one `<sha256>.gem` file per record in the archive directory.
The inventory must have one `ruby` platform, only RubyGems.org releases,
complete `CHECKSUMS` entries and numeric `x.y.z` versions. DepReach
accepts a small ASCII Gemfile with blank lines, a literal source and
one literal root requirement per line, for example

```ruby
source "https://rubygems.org"
gem "leaf", "~> 1.2"
```

Comments, groups, dynamic expressions, platform variants, local overrides,
`gems.rb`, `gems.locked`, `.bundle` and `vendor/cache` block this
profile. The graph is limited to 128 packages and 2,048 edges. Each
`.gem` must be a regular USTAR archive with matching metadata and
file inventory. Native extensions, executables, plugins and ambiguous
paths are unsupported. Allow up to 256 release records, 16 MiB per
archive, 32 MiB expanded per package and a 128 MiB batch budget.
Metadata must start with `--- !ruby/object:Gem::Specification` and use
the plain integer `4` for `specification_version`. Quote single-part
and two-part version strings such as `'0'` and `'1.10'`. A YAML
number can lose version precision. Ruby symbols are restricted to
dependency types. The parser reads the supported fields without creating
objects from Ruby tags.

DepReach compares the checksums in the lock, approved release list and
archives, and compares every requirement with the locked graph. It
passes only synthetic names, numeric versions and constraints to a
trusted RubyGems resolver in a temporary directory. The old and new
selections must satisfy the running Ruby and RubyGems versions and all
parent constraints. No Gemfile, gemspec or gem code is executed during
resolution. The selected package must retain its dependencies. The
proposed lock changes only the selected version and its checksum.
DepReach checks the interpreter path, file identity and SHA-256 before
and after each resolution. Protect the entire toolchain and its libraries
against concurrent writes throughout the job.

Inspect `proposal.json`, `proposed-sbom.json` and the rescan under
`project-0001`. The original scan stays partial. A clean candidate
can leave unrelated findings open. A blocked update returns 3 and
keeps the original findings. To test, repeat the command with a new
output directory and `--verify-image` set to a trusted local checker
image ID. Supply your test suite and offline dependencies in that
image. Both project snapshots must pass. Check that the suite actually
uses the corresponding locked dependencies. DepReach records the
custom checker's exit status and cannot verify its internal assertions.

Only a fresh invocation with both `--verify-image` and `--apply`
may edit the lock. The scan policy, project tests, verified snapshots,
archive hashes and repeated native resolution must still agree. A
missing release, a conflicting secondary parent or changed inputs
withhold the edit. Review the diff and run a new scan after applying.

## Composer patch updates

Start with a [Composer scan](CI.md#composer-dependency-paths). The plan
identifies each affected installation, its first parent on a supported
path and a possible stable patch in the same major and minor series.
`depreach fix --dry-run` can also review a saved findings array. A path
alone does not establish every parent constraint or development scope.
Keep an open risk when a fixed release is unknown.

Use the following dedicated job for a single root `composer.json` and
`composer.lock`. Include both runtime and development dependencies. Keep
the toolchain, snapshot and archive directory in separate trusted locations
outside the checkout and report. Use absolute local paths.

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json \
  --composer-php /usr/bin/php \
  --composer-phar /trusted/composer-2.11.4.phar \
  --composer-releases /trusted/approved.json \
  --composer-archives /trusted/zips \
  -o /reports/preview
```

Use a trusted PHP CLI with its distribution modules. DepReach checks
Composer 2.11.4 against SHA-256
`564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de`.
Keep the PHAR path free of `#` and use a clean system temporary directory.
The tool runs outside the project. Its input contains generated package
names, numeric versions and checked constraints. Both selections must
resolve to the exact original scopes and edges with one version changed.
The resolver disables network access, package installation, plugins and
scripts. Ordinary scans run without PHP or Composer.

Prepare `approved.json` independently. Each `package` is a complete lock
entry for one approved release. Include every locked library and the
candidate. This example shows one entry with illustrative digests.

```json
{
  "schema": 1,
  "packages": [
    {
      "package": {
        "name": "example/codec",
        "version": "1.2.4",
        "type": "library",
        "source": {
          "type": "git",
          "url": "https://github.com/example/codec.git",
          "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "dist": {
          "type": "zip",
          "url": "https://api.github.com/repos/example/codec/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "shasum": ""
        }
      },
      "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
    }
  ]
}
```

Place each approved archive in `zips/<sha256>.zip` with no extra files.
The SHA-256 covers the original ZIP bytes. A checksum by itself cannot
establish publisher identity. DepReach checks the common root directory,
the embedded `composer.json` and its name, declared version, requirements
and PSR-4 mappings. It reads ZIPs in memory without extracting package files.

* The supported graph has up to 128 distinct libraries with lower-case
  names, matching GitHub origins and stable `x.y.z` versions with an optional
  `v` prefix. The release manifest covers up to 256 records and 4 MiB.
  Each archive is limited to 16 MiB compressed and 32 MiB expanded.
  The combined size limit is 128 MiB for each representation.
* Select exactly one newer patch. Every parent must accept it, including
  any development dependency. The candidate must preserve its own runtime
  requirements. Platform requirements, plugins, scripts, custom repositories,
  unsupported metadata and missing or inconsistent releases block changes.
  The PHP runtime remains unverified, so coverage is partial and
  `--require-complete` blocks application.
* Inspect `project-0001/proposal.json`, `proposed-sbom.json` and
  `open-risks.json`. The rescan uses the same advisory snapshot. Any new
  finding or unresolved lookup blocks the patch. Unrelated existing
  findings stay visible in `rescan.remaining`. The original scan and its
  policy decision still describe the starting project.

To check the project, repeat the preview with a fresh output directory and
`--verify-image "$CHECKER"`. The trusted digest-pinned image supplies its
own offline inputs and test command. The external ZIP directory is never
mounted into it. Add `--apply` to allow writing `composer.lock` only after
the baseline and candidate pass and the inputs are rechecked. A failed
baseline blocks the comparison. A failing candidate records a regression.
Run a new scan after applying. This profile does not submit a draft.

## Maven patch updates from a local repository

Use a checkout with one root `pom.xml`. Keep any `maven-deps.json`
export outside it for this operation. Prepare a dedicated repository
and a separate trusted release manifest outside the checkout and report.

```sh
depreach ci /work/app --offline --advisories /trusted/osv.json \
  --maven-repo /trusted/m2 --maven-releases /trusted/releases.json \
  --require-complete -o /reports/preview
```

The manifest is a UTF-8 JSON array with one record per exact release.
Include all selected dependencies and the candidate. Replace the illustrative
digests below with independently approved lowercase SHA-256 values.

```json
[
  {
    "groupId": "org.example.demo",
    "artifactId": "leaf",
    "version": "1.0.1",
    "pom_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
    "jar_sha256": "2222222222222222222222222222222222222222222222222222222222222222"
  }
]
```

Use the [Maven repository layout](https://maven.apache.org/repositories/layout.html).
For this record the repository must contain
`org/example/demo/leaf/1.0.1/leaf-1.0.1.pom` and the sibling
`leaf-1.0.1.jar`. Each pair is bound to the manifest. DepReach reads
the POM as data and checks the JAR bytes without unpacking or running them.
Generate the manifest from a source you already trust. Matching a locally
computed checksum alone cannot establish provenance.

The `maven-repository` provider models a narrow subset of Maven.

* Each POM declares model version 4.0.0, group, artifact and version.
  Packaging is `jar`. Dependencies are ordinary non-optional compile JARs.
  Use literal lower-case ASCII identifiers and numeric `X.Y.Z` versions.
  No inherited POMs, modules, properties, plugins, profiles, ranges, shared
  nodes or configuration in `.mvn` are supported. Other project metadata
  can also exclude a POM from this profile.
* The tree has at most 63 dependencies and 24 levels. Limits include
  256 KiB per POM, 32 MiB per JAR, 128 MiB of selected repository files
  and a manifest of at most 1 MiB and 1,024 records.
* One affected coordinate can advance within its existing major and minor
  version. A direct edit replaces its version. A transitive edit inserts
  or updates a single root [dependencyManagement entry](https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html#dependency-management).
  Every other selected version and every edge must remain identical.
  DepReach checks all resulting versions against the same advisory source.

Inspect `project-0001/proposal.json` and `proposed-sbom.json`.
The inventory describes the supported POM model. A full export from the
real build can cover additional scopes. A failed resolution keeps any
available direct findings and blocks editing. To apply, repeat the command
with a new report directory and `--verify-image "$CHECKER" --apply`.
The trusted digest-pinned image must supply its own matching offline
repository, build tools and project tests. It must check both builds.
The host repository is never mounted into a custom checker. DepReach
revalidates the inputs before writing. Run a fresh scan after application.
This profile does not use a public registry or submit drafts.

## NuGet patch updates for .NET 8

The explicit NuGet updater handles one C# project with a single
`packages.lock.json`. Start with a clean copy of the project. Keep the
trusted release manifest, archive directory and advisory snapshot separate
from it. Use absolute paths to the manifest and archive directory.

```sh
depreach ci ./app --offline --advisories "$OSV" \
  --nuget-feed "$APPROVED_FEED" --nuget-releases "$APPROVED_MANIFEST" \
  -o reports/nuget-preview
```

The UTF-8 release manifest has `schema_version` 1 and a `packages` array.
Include a record for each installed archive and the candidate. A record
contains only `id`, `version`, `listed` set to `true` and `sha512`,
the canonical base64 SHA-512 digest of the original `.nupkg` bytes.
Use digests from an independent release approval process. Hashes computed
from an untrusted feed alone cannot establish publisher identity.
The directory must contain exactly the listed archives named like
`sample.codec.1.2.4.nupkg` with lowercase package IDs.

The supported layout has a single root `Microsoft.NET.Sdk` project,
one property group targeting `net8.0` and a single item group of simple
`PackageReference` entries. The v1 lock must contain one connected graph
of up to 63 direct and transitive packages. Shared MSBuild configuration,
project references, other build targets, multiple projects, central
version management and extra inventories such as a prior restore export
are outside this update mode. Use a separate input for export analysis.

Only a patch increase within the same major and minor is supported.
DepReach checks the lock against the manifest and package metadata.
The candidate must keep the same child dependencies and satisfy every
parent range. A direct reference becomes an
[exact pin](https://learn.microsoft.com/en-us/nuget/concepts/package-versioning#version-ranges)
such as `[1.2.4]`. For a transitive package DepReach adds that reference
and promotes the corresponding lock entry to `Direct`. This can change
[future resolution](https://learn.microsoft.com/en-us/nuget/concepts/dependency-resolution#direct-dependency-wins).
Review the pin when updating its parents.

The feed reader accepts a limited unsigned package layout with metadata,
one dependency group for `net8.0` or no dependencies, and files under
`lib/net8.0` limited to DLLs or an empty `_._` placeholder. Assemblies
are treated as bytes. Custom targets, scripts, analyzers and native code
layouts are unsupported. Limits include 64 records, a 256 KiB manifest,
16 MiB per archive, 32 MiB expanded per archive, 128 files per package
and 128 MiB total in each form.

Review `project-0001/proposal.json` and `proposed-sbom.json`.
The preview reparses both proposed files and rescans the complete
set of locked packages. A successful rescan does not prove that the SDK
can restore the pair. Coverage still describes the original inventory.
To allow writes, repeat the command with a fresh output directory,
`--verify-image "$CHECKER" --apply` and a disposable checkout.
Provide a trusted, digest-pinned checker with both approved package sets
already available. It must run [a locked restore](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-restore)
and your project tests on both snapshots. The custom checker has no
network or host feed mount. DepReach checks its outcome and input hashes.
It cannot establish which tests a custom checker ran. A changed input,
failed check or write error blocks the update or triggers rollback.
Run a fresh scan after applying. GitHub draft delivery is unavailable
in this mode.

## Go module update plans

For `go.mod` and a [captured package list](CI.md#go-package-imports),
look for `plan.json` in the project directory. A stable, newer fix hint
in the same major version can produce a review candidate. DepReach
normalizes the optional `v` on the hint and checks the module's major
version suffix. Unresolved version evidence, conflicting hints or a
reported finding for the target prevent a recommendation.

Follow `instances[].root_dependency` to the first imported module.
Several imported packages from the same module can belong to a direct
dependency. An indirect declaration in `go.mod` alone cannot establish
its parent. Use the recorded package path to choose what to update.
Confirm the [selected versions](https://go.dev/ref/mod#minimal-version-selection)
in a trusted build, run tests and rescan the resulting package list.
The plan itself is read-only. You can [track a candidate release](CI.md#recheck-go-module-availability)
using a saved download receipt.

### Update one Go requirement

Use an isolated checkout with a single root `go.mod` and `go.sum`.
The example assumes that a trusted build has already approved both the
current graph and the candidate. Keep the two inputs outside the checkout
and report directory.

```bash
depreach ci /work/app -o reports/go-preview --offline \
  --advisories /trusted/osv.json --go-proxy /trusted/proxy \
  --go-releases /trusted/downloads.json

depreach ci /work/app -o reports/go-apply --offline \
  --advisories /trusted/osv.json --go-proxy /trusted/proxy \
  --go-releases /trusted/downloads.json \
  --verify-image "$GO_CHECKER_IMAGE" --apply
```

1. Supply a [download receipt](CI.md#recheck-go-module-availability) for every
   selected module and the candidate. Provide each matching `.mod` and
   `.zip` under `<module>/@v/<version>` in the local proxy. For example,
   a prepared Go module cache can provide this layout in `cache/download`.
   The trusted receipts are the reference for integrity checks. Keep them
   independent of the scanned code.
2. DepReach checks [Go content hashes](https://pkg.go.dev/golang.org/x/mod/sumdb/dirhash#Hash1)
   without extracting archives or invoking Go. It checks both active `h1`
   entries for each selected version and refuses conflicting candidate
   checksums. Historical entries are retained after format and ordering
   checks. See `project-0001/proposal.json` for hashes of both files,
   module counts and the advisory rescan of the proposed versions.
3. Use [the built-in Go profile](#built-in-go-checks) or a digest-pinned
   [custom checker](#test-the-project-before-writing) with its own
   approved offline modules and toolchain. The verifier mounts only the
   project snapshots. Have the checker confirm the selected versions, run
   tests with `-mod=readonly` and reject any module file changes. Omit
   `--apply` to exercise both copies without touching the checkout.
4. On success, DepReach rechecks the inputs, replaces one version and
   adds up to two checksums. If the second write fails, it attempts to
   restore the first. Use a disposable checkout with no concurrent writers.
   Generate a fresh package export to see the new import graph.

The initial profile accepts up to 63 external modules and a single stable
upgrade within one major. It supports plain ASCII `module`, `go` (1.17
or newer) and `require` declarations, including `// indirect`. Module
paths must be lowercase. All requirements must be enumerated at the root
and connected to direct dependencies. Before the edit, every parent must
name exactly the recorded minimum. A candidate must preserve its own
requirements. A parent can still name the previous version after this edit.
A subsequent edit with that older parent minimum needs manual review.
Workspaces, vendoring, replacements, pre-releases and ambiguous graphs
are outside this profile.

Limits include 256 KiB per module file, 4 MiB for `go.sum`, 4,096 entries
and 16 MiB per archive (compressed and expanded), and 64 MiB total in
each direction. Only simple stored or deflated ZIPs with portable ASCII
names are accepted. A failed check blocks writing. The original findings
and partial coverage remain visible even after success. `--require-complete`
stops on this limitation. The offline snapshot mode supports local updates.
For a standalone public-dependency project, `depreach init . --autopilot --allow-go`
previews a [GitHub draft workflow](CI.md#go-update-drafts). Delivery requires the
built-in checker and a match between the verified files and the GitHub tree.
An existing draft or a repository change can block delivery. No automatic merge.

### Built-in Go checks

Use an isolated Linux x86-64 Docker worker with a disposable checkout
and no secrets. Provision the [Go 1.26.12 bookworm image](https://hub.docker.com/_/golang)
by its Linux amd64 manifest digest on the worker. Pulling the image is a
separate preparation step and requires access to the registry.

```bash
docker pull docker.io/library/golang@sha256:a446c5af8caa4baa7ca94c57ed5c790ad749df3e5795c2fbf429c54c6488655a

depreach ci /work/app -o reports/go-checked --offline \
  --advisories /trusted/osv.json --go-proxy /trusted/proxy \
  --go-releases /trusted/downloads.json --verify-go
```

Use a fresh output directory and add `--apply` when ready to write.
With `--verify-go` the default checker image is fixed. Omit that flag
to use an operator-provided `--verify-image` instead.

For a project with **only public dependencies**, you can replace the
local proxy and receipt paths with an explicit download permission.
Use the same pinned image, a Linux amd64 worker and a local Docker daemon.

```sh
depreach ci /work/app --allow-go --verify-go \
  --advisories /trusted/osv.json -o /reports/checked
```

This sends the selected module names and versions, including indirect
dependencies and one candidate, to the [public Go proxy and checksum
service](https://go.dev/ref/mod#authenticating). Do not use this flag for
private modules. The downloader ignores local proxy and privacy settings.
Advisory lookup is configured separately. `--offline` and `--allow-go`
are mutually exclusive.

With one eligible candidate, a separate container runs
[`go mod download -json`](https://go.dev/ref/mod#go-mod-download) on
exact coordinates only. The container has network access, no mounted
checkout, no host cache and no registry credentials. Neither the root
module nor historical checksums alone add download requests. All original
modules need both checksums in `go.sum`. The CLI checks the returned
release set and bytes, stores only a count and a digest of the filtered
receipts in the summary, and removes its temporary files after the run.
Failure to fetch or verify a release blocks the change. There is no
fallback to version control or a direct download from the module host.

For each project snapshot DepReach creates a separate
[file proxy](https://go.dev/ref/mod#file-proxy) from the verified bytes.
The read-only mount contains just the selected versions, generated
metadata and any previously checked module declaration still required
by a parent. The worker receives neither the original proxy nor the
receipt file. It has no network access. Automatic toolchain downloads,
workspaces and cgo are disabled.

Inside each container the checker confirms the hashes of `go.mod` and
`go.sum` and the exact versions from `go list -mod=readonly -m -json all`.
It then runs [`go test`](https://pkg.go.dev/cmd/go#hdr-Test_packages)
with `-mod=readonly -count=1 -json -buildvcs=false ./...`. The project
must run at least one top-level `Test`. A skipped test, changed module
file, failed build, failed test or more than 8 MiB of standard output
from either command blocks the update. A package without test files
may coexist with passing tests elsewhere.

Inspect `go_checks` in `summary.json` and `verification.json`. The two
copies must agree on the number and hash of package-qualified test
names, including subtests. Test names and logs stay in the container.
Test identities, module archives, receipts and the source snapshot
are checked separately. A pass covers the observed suite on this Go
toolchain and target. Other build tags, cgo, production configuration
and the completeness of the tests remain outside that result.

## Trace Python pins

When `requirements.in` sits beside `requirements.txt`, CI can follow a
direct requirement through each release's `Requires-Dist` constraints.
The text file must have unambiguous exact pins. Supply trusted release
documents for every pin and any proposed version.

```bash
depreach ci app --offline --advisories /data/osv.json --releases /data/pypi.json \
  --python-version 3.11.9 --output reports/python-graph
```

For example, `requirements.in` can declare `web>=1,<2` and the pins can
contain `web==1.0` and `leaf==3.0`. If the matching `web` document declares
`leaf>=3,<4`, a proposed `leaf==4.0` conflicts with its parent. Inspect
`dependency_paths` in the finding, `root_dependency` in the plan and
`pin_graph` in the inventory. With several parents the plan marks
`review_other_parents`. A shortest path explains one route, while all
applicable constraints participate in the update check.

The graph supports up to 128 distinct pins and 2,048 edges, simple
environment markers and positive extra selections. Includes, direct
URLs, ambiguous versions and missing release metadata can prevent
resolution. Even a resolved graph keeps the partial coverage label.
It describes the declarations and metadata. It cannot certify the
installed environment or prove a code call path.

By default no registry is contacted for these paths. `--allow-pypi`
permits disclosure of names and versions, including any base checkout.
Graph lookups share a cache and a budget of 64 fresh requests, 64 MiB
of serialized metadata and 120 seconds to start requests. An outage
keeps advisory matches visible and stops writes. A missing snapshot
record leaves a coverage gap. On a proposed update CI rebuilds the graph
and checks the original declaration hash again before applying changes.

## Offline uv lock updates

Use the scanner in a trusted environment matching the Python minor version
in the application. Provide absolute paths to a trusted `uv` executable,
a separate prepared cache and a PyPI release snapshot outside the project.
The resolver may write its own cache metadata. Use a dedicated cache.

```bash
depreach ci /work/app --offline --advisories /data/osv.json \
  --releases /data/releases.json --uv-binary /opt/tools/uv \
  --uv-cache /data/uv-cache --output reports/uv-preview
```

DepReach delegates [lock management](https://docs.astral.sh/uv/concepts/projects/layout/)
to uv. It stages two validated files, runs
[`uv lock --check`](https://docs.astral.sh/uv/concepts/projects/sync/),
requests one exact `--upgrade-package`, then checks the result again.
All three calls are offline with builds, Python downloads, external
configuration and custom sources disabled. No executable is selected from
the application or its PATH. Use a system temporary directory outside
any Python project. The integration was exercised with
[uv 0.14.0](https://pypi.org/project/uv/0.14.0/).

Supported inputs are intentionally limited.

- A single root `uv.lock` v1 revision 5, up to 1 MiB, and a `pyproject.toml`
  up to 128 KiB with only the project's name, version, Python minor range
  and simple dependencies. The virtual root uses `.`. Builds, workspace
  members, markers, alternative sources, extras and dependency groups
  fall outside this profile.
- Up to 63 distinct PyPI releases, one universal `py3-none-any` wheel
  and one source tarball per release. The snapshot must describe all
  original releases and the candidate. It must include explicit Python
  constraints, dependency lists, yanked flags and matching file metadata.
  The scanner checks names, hashes, sizes, URLs and upload times against
  the lock. Archive contents remain unverified.
- One direct or transitive dependency with a single higher version
  suggested by all its advisories. Both graphs must satisfy every
  constraint and differ only in that version and its associated files.
  A missing cache entry or another change blocks the suggestion.

Inspect `proposal.json` for the result of the lock checks and rescan.
The preview preserves the original checkout. For a local write, add
`--verify-image "$UV_CHECK_IMAGE" --apply` with a trusted pinned
[custom checker](#verified-proposals) that can test both snapshots offline.
The checker is responsible for exercising the actual lock and project.
Built-in pip verification and automated draft delivery are unavailable
for this profile.

## Try it locally

```bash
depreach fix --dry-run --input reports/my-app/report.json --requirements ./my-app/requirements.txt
depreach fix --dry-run --input reports/npm-scan/vulnerabilities.json --output plan.json
```

With no output path the plan goes to stdout. Provide a new filename in an
existing directory to save it. The CLI refuses to overwrite an existing
file. Exit 0 means the plan was generated, including an empty plan or one
with unresolved actions. Invalid arguments and rejected input exit 2.
Keep the scanner's own exit code for CI policy.

For a reproducible offline example, save this **synthetic** input as
`sample.json` and put `demo==1.2.0` on line 1 of `sample.txt`.

```json
[
  {"purl":"pkg:pypi/demo@1.2.0","installed_version":"1.2.0","cve":"TEST-1","vdb_fix_versions":["1.3.0"]},
  {"purl":"pkg:pypi/other@2.0.0","installed_version":"2.0.0","cve":"TEST-2","affected_version":"<3"}
]
```

```bash
depreach fix --dry-run -i sample.json --requirements sample.txt
```

The first action previews `demo==1.3.0` on line 1. The second keeps the risk
open with `no_version_evidence`. The string `<3` alone cannot establish
a fixed release. Every action retains `verification: "not_run"`.

## Interpreting a plan

The CLI fingerprints the exact report bytes and optional requirements
file. Actions are grouped by versioned PURL. The scope is limited to the
supplied findings. Ignored results and dependencies missing from the
original inventory cannot be recovered from this file.

| Status | Meaning |
|---|---|
| `review_candidate` | All supplied advisories for this PURL point to one newer version worth checking |
| `no_version_evidence` | At least one advisory has no usable hint. Check vendor guidance and monitor the release. Older reports often have no hints |
| `conflicting_versions` | Hints disagree. Review release branches and constraints |
| `candidate_has_findings` | The report already names the target as affected. Review those findings first |

New scans retain usable `fix_version` hints from matching VDB package
prefixes in `vdb_fix_versions`. A provider can derive a hint from a range.
The preview accepts plain numeric releases, requiring three components for
npm. It excludes placeholders, prereleases and downgrades. Support for
qualifiers and custom registries is limited. A candidate may be unpublished,
withdrawn, incompatible or affected by a different advisory.

For simple Python requirements, `pin_preview` shows a normalized declaration
and line number. It requires the same package and exact version spelling in
a file of unique, plain `name==version` declarations. Extras, constraints,
hashes, markers, line continuations and includes disable line previews.
No referenced files are opened. A pin in this file can itself be transitive.

For npm, inspect `instances` for the root declaration and dependency group
of each locked copy. The candidate version belongs to the affected leaf.
Do not use it as the version of the parent. Check other parents, re-resolve
the lockfile and verify every copy. A missing root path remains unknown.
See [npm installation evidence](NPM.md).

## Scan coverage in pipelines

Successful Python and npm `--scan` exports include a version 1
`scan-summary.json`, with SHA256 digests of the SBOM and report. Capture the
path printed by that successful run. If a filename is reserved, a numbered
alternative is used. Use a fresh workspace for concurrent scans of projects
with the same name. Individual files are written atomically. A directory
is not a transaction. Ignore old artifacts after a failed run.

Read the inventory provider, instance and unique version counts, coverage
limitations, totals before/after filtering, VDB update status and snapshot
time alongside the findings. A skipped or failed refresh leaves the
database age dependent on the local copy. Missing or empty databases
remain scan errors. Pinned requirements have partial coverage. A complete
npm lockfile graph alone cannot establish the installed tree or validate
all version ranges.

To re-render the saved coverage card, pass the original matching files.
The command rejects mismatched hashes.

```bash
python -m scripts.html_report --input reports/my-app/report.json --sbom reports/my-app/my-app_sbom.json --summary reports/my-app/scan-summary.json --output refreshed.html
```

The [roadmap](ROADMAP.md) covers release verification, isolated updates,
before/after tests, rescan, PR automation and monitoring for fixes.


## Verified proposals

The [CI command](CI.md) builds its own plan from the current inventory.
It never applies a saved preview or arbitrary patch. During a normal scan,
changes are opt-in. The following illustrates a trusted checkout with
local advisory and registry data held outside the project.

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --releases trusted/pypi.json --npm-releases trusted/npm.json \
  --output reports/proposal
```

Inspect `project-*/proposal.json` and `proposed-sbom.json`. Look for
`apply_eligible` and the independent `rescan` of the edited bytes.
`plan.json` preserves the initial, unverified hints. The Python preview
diff omits comments and context to avoid disclosing incidental secrets.
It is intended for review. The scanner computes the edited bytes separately.
To [compare proposals](AI_REVIEW.md#compare-repair-proposals), preserve
the complete CI directories and run `depreach rank reports/proposal --repairs -o reports/order.json`.
The default comparison is offline and retains failed checks and open findings.

| Update | Requirements for a staged change |
|---|---|
| Python | A file of simple numeric, exact pins. Every reported advisory for a changed pin provides a usable version hint. A compatible non-yanked wheel exists. The new version has no matches in the same source. The pinned dependencies satisfy the known direct and reverse constraints. Missing release metadata or dependencies block writing |
| npm | A v3 npm lock with every installation available. Public registry metadata and canonical SHA-512 integrity are required. Incoming ranges and peers must accept the new versions. Every affected copy is updated together. The reconstructed graph must preserve locations and edges |

### Update an npm package with its own dependencies

Suppose `wrapper@1.0.0` has an advisory and depends on `leaf@2.3.4`
and `shared@3.1.0`. If the fixed `wrapper@1.1.0` keeps those requirements,
DepReach can update each affected installation, including copies nested
behind different parents. Supply both exact registry release records in
`--npm-releases` or allow the two metadata lookups with `--allow-npm`.
No alternative version search is needed for this case.

The `unchanged_npm_dependencies` strategy handles one affected package
version in a complete v3 lock. Each incoming range must allow the new
version within the same major, or the same minor for a zero major.
Ordinary child declarations must match exactly, even when a wider range
would select the same version. Each copy must resolve to the same children
at the same physical paths as before. Different copies may resolve
different compatible versions. Existing copies of the fixed release
must agree with its registry metadata. The checker also compares development
and production scope. Aliases, peers, optional edges and install hooks
block this strategy.

Only `version`, `resolved` and `integrity` change in the affected entries.
The inventory is rebuilt and rescanned. Check `proposal.json` for the
installation locations and `dependency_count` per updated package. Metadata
checks cannot establish the contents of an archive. Use the
[built-in Node check](#built-in-nodejs-checks) to verify actual archives
and run the project tests before accepting the change.

### Update one shared pnpm version

For `pnpm-lock.yaml` v9 with one root importer, supply npm metadata for
**all** locked versions and one suggested replacement. Use the same
`--npm-releases` snapshot format as above. `--allow-npm` opts into exact
release lookups instead. That option sends package names and versions to
the public registry. A network metadata window covers up to 64 new
lookups, 64 MiB and 120 seconds per scan.

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --npm-releases trusted/npm.json -o reports/pnpm-preview
depreach ci work --offline --advisories trusted/osv.json \
  --npm-releases trusted/npm.json --verify-image "$CHECK_IMAGE" \
  --apply -o reports/pnpm-tested
```

The first command prepares an in-memory update. The second requires a
[trusted checker image](#test-the-project-before-writing) pinned by digest
and already present on the runner. Use a disposable working copy. A custom
checker should validate both sets of packages and run the project's
tests. A successful custom check records its exit status. DepReach
itself checks registry metadata only in this mode. For built-in archive
verification or draft delivery, use [frozen pnpm installs](#frozen-pnpm-installs-in-the-node-checker).

DepReach compares the root `package.json` requirements with the lock.
For each package, it matches the declared SHA-512 to the exact release and
tests every parent range against its resolved child. The replacement must
preserve the package's own requirements. The edit changes the necessary
keys, incoming version references and integrity value, preserving comments
and line endings. A fresh inventory of those exact bytes must reproduce
every edge and remove the selected advisory without introducing another.
Two parents of a shared dependency must both accept the new version.

Only the selected version changes, and only after both project checks pass.
Use a single root project with development dependencies included.
The profile accepts up to 63 package snapshots, 512 edges, 2 MiB of YAML
and a 1 MiB manifest. It abstains on peers, aliases, optional edges,
workspace links, install hooks, unsupported resolution settings, existing
copies of the target version or a change that would need a new graph.
Several vulnerabilities in different packages need separate planning.
See the [pnpm install reference](https://pnpm.io/cli/install) for frozen
lockfiles and the offline package store.

### When the first version does not fit

The scanner first tries the advisory target. Local release snapshots can
also support a bounded search of up to 64 combinations per project.

- For Python, an advisory that suggests `1.3` and another that suggests
  `1.4` can lead to `1.4`. The snapshot must contain metadata at the
  highest applicable boundary. If that release is yanked, lacks a compatible
  wheel or conflicts with another pin, the search considers higher releases
  in the same major line, or the same minor line below 1.0. It rejects
  ambiguous minima. `selection: minimum_compatible_snapshot` describes
  the supplied releases only. Each change is checked against the advisory
  source again.
- For a single affected npm leaf version, an ordinary dependency constraint
  at an immediate parent can prevent an update. Supply metadata for the
  installed and candidate parent versions and the target leaf. A
  `parent_upgrade` proposal must preserve dependency names, validate all
  incoming constraints and keep `package.json` unchanged. Incompatible
  peer, optional or root ranges still block the update.

The initial hint stays in `plan.json`. Read `proposal.json` for the selected
versions, failed attempts, verification scope and reasons for stopping.
The live registry options query exact versions by default. To extend that
search, pass `--search-alternatives` with `--allow-pypi` or `--allow-npm`.
The extra option can disclose package names, including the names of
blocking npm parents. It requests version listings from the enabled
registry and queries version-specific metadata. Extra searches share a
limit of 64 lookups and 64 MiB of serialized metadata per scan. After
120 seconds the scanner stops starting new lookups. Each project search
is limited to 32 lookups. Check `registry_search` for the search scope,
truncation, reasons for stopping and a digest of the candidate records.
The chosen release belongs to that window. Other releases may exist.

Neither path downloads or builds target packages for metadata checks.
A registry digest is a claim about a file until the installer verifies its
bytes. Verify against the same target platform as deployment. Complex pins,
project-wide overrides, missing lock edges, version conflicts and changes
to the graph can all leave an open risk. These limits prevent a partial
rewrite of unsupported dependency graphs.

To permit public metadata lookups, replace the registry snapshot options
with `--allow-pypi` or `--allow-npm` and remove `--offline`. These
options transmit package names and versions. Neither option sends source.
Use `--apply` only on a trusted, disposable checkout. A policy failure or
detected change to the checked inputs prevents writing. The scanner checks
each original file before replacing it and attempts rollback on a later
failure. Concurrent editing and interrupted writes can still invalidate
a multi-file change. Keep a clean copy. The top-level findings always
describe the original checkout.

### Cargo lock updates

```bash
depreach ci rust-app -o reports/rust-preview --offline \
  --advisories trusted/osv.json --cargo-releases trusted/crates.json
```

Supply a JSON array with one unmodified [index entry](https://doc.rust-lang.org/cargo/reference/registry-index.html)
per installed crate version and candidate. The snapshot is limited to 16 MiB.
For online use replace the registry snapshot and `--offline` with
`--allow-cargo`. DepReach sends lowercased crate names to `index.crates.io`.
The loader uses the sparse index with a shared limit of 64 lookups and
32 MiB for one invocation. It rejects redirects. No crate archive is fetched.

The initial subset accepts one local package in `Cargo.toml`, a v3 or v4
`Cargo.lock` and up to 63 distinct crates.io dependencies. Each package
name maps to a single stable three-part release. DepReach checks all
[version constraints](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html),
the full recorded parent graph, yanked flags and current checksums.
One unambiguous update can change a version and checksum while preserving
the graph and dependency requirements. A repeat scan checks the proposed
bytes and emits `proposed-sbom.json`. Features, MSRV, workspaces, patches,
alternate registries, aliases, build, optional, dev and target-specific
dependencies, qualified lock references and unknown fields can block a proposal.

This is a metadata check. Deployment features and target remain unknown.
`--require-complete` therefore blocks a write even after a successful
rescan. Use `--apply` only in a disposable checkout. A custom trusted
`--verify-image` can run Cargo in locked, offline mode with its own cached
dependencies and tests. The built-in Python and Node checkers cannot
verify Rust projects. To prepare a separate GitHub draft workflow with
only the crates.io registry enabled, use `depreach init . --action-sha
"$DEPREACH_ACTION_SHA" --cargo-draft "$CARGO_CHECKER_IMAGE"`. Supply a
reviewed image digest. The generated job must verify both snapshots before
delivery. `watch` accepts the same release options for metadata notifications.

## Test the project before writing

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --releases trusted/pypi.json --verify-image "$CHECK_IMAGE" \
  --verify-timeout 300 --apply --output reports/verified
```

Supply a trusted, already present Linux image identified by
`registry/name@sha256:<64 hex digits>` or its full `sha256:<64 hex digits>`
local ID. Prepare it with an offline toolchain, an offline dependency
cache for both versions, `/bin/sh`, `cp` and an executable
`/usr/local/bin/depreach-check`. The checker receives a writable project
copy as its working directory. It must install or resolve the exact
dependencies from that copy and run the project's build and regression
tests. Return a nonzero status on any failure, including skipped required
checks. An exit code alone is only as meaningful as the trusted checker.

The runner uses [Docker run](https://docs.docker.com/reference/cli/docker/container/run/)
with no network, no image pulls, a read-only root filesystem, a read-only
input mount, an unprivileged user and separate temporary filesystems for
each run. Output is suppressed. `verification.json` records both snapshot
hashes, the image, command and outcomes. The scanner recomputes both
snapshots from the checkout and proposed bytes after testing. Each side
must carry a passing check and a zero exit code. A broken baseline, timeout or test
regression blocks writing. Some update profiles allow `--apply` after
metadata checks and a rescan alone. A pnpm write always requires a
checker. With no eligible change, no tests run.

Use a dedicated worker and a clean, secret-free checkout. The snapshot
excludes hidden files, common credential names and build outputs. This
can omit project configuration needed by tests. It cannot recognize secrets
embedded in arbitrary source files. A Docker container shares the host
kernel. Never use a privileged runner or hand a Docker socket to project code.

### Built-in Python checks

For a project with one fully pinned root `requirements.txt`, use
`--verify-python unittest` or `--verify-python pytest`. The built-in profile
uses the pinned Linux CPython 3.11 image below. The local CLI requires it
to be present already. The generated GitHub workflow pulls it by digest.

```bash
docker pull docker.io/library/python@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254
depreach ci work --offline --advisories trusted/osv.json \
  --releases trusted/pypi.json --wheelhouse trusted/wheels \
  --verify-python unittest --output reports/python-checked
```

- Supply [PyPI release JSON](https://docs.pypi.org/api/json/) for every
  original and proposed pin. Each needs one matching, non-yanked universal
  `py3-none-any` or `py2.py3-none-any` wheel with a SHA-256 digest. Keep
  the wheel directory outside the checkout. The staging limit is 64 distinct
  releases, 50 MiB per wheel and 180 MiB across both copies.
- For online staging, replace `--releases` and `--wheelhouse` with
  `--allow-pypi --download-wheels` and remove `--offline`. This sends
  package identities to PyPI and fetches archives from `files.pythonhosted.org`.
  The local wheelhouse mode never downloads missing archives.
- Each copy gets a separate temporary environment. Inside the container,
  the checker verifies the hashes, identity and pure-Python wheel layout.
  It rejects native libraries, bytecode, `.pth` files and direct dependency
  URLs. [pip hash checking](https://pip.pypa.io/en/stable/topics/secure-installs/)
  and offline resolution check both sets against actual wheel metadata.
  Missing registry `requires_dist` data leaves the proposal waiting for
  these checks. A known missing pin still blocks the update.
- Discovery starts in `tests/` when present, otherwise at the project root.
  Pytest and its dependencies must be in the pins. Project `addopts` and
  plugin autoload are disabled. The tests and `conftest.py` can run code.
  Empty suites, skips, expected failures, deselection, duplicate IDs and
  a different set of test IDs block the update. A passing run records
  the count and hash of the test IDs in `verification.json`.

For an application with imports such as `from shop import total` and a
package in `src/shop/__init__.py`, the built-in pytest profile recognizes
this explicit [pytest search path](https://docs.pytest.org/en/stable/reference/reference.html#confval-pythonpath)
in a tool-only `pyproject.toml`.

```toml
[tool.pytest.ini_options]
pythonpath = ["src"]
testpaths = ["tests"]
```

The `testpaths` entry is optional and requires a real `tests/` directory.
Keep the settings limited to those shown. DepReach validates the layout
when selecting a profile, when preparing isolated copies and again before
using the results. The worker imports pytest from the pinned wheels first
and checks actual import names before adding `src`. The project is never
installed. Import name collisions, additional pytest configurations,
links and custom search paths block this mode. Automatic Python migrations
currently require the original root layout. Check `python_source_root` in
`verification.json` to see whether the extra path was used.

Use only a trusted checkout on a dedicated Linux worker. A project test
can influence its own result. Matching IDs do not measure coverage or
prove that a change preserves behavior outside the suite. Add `--apply`
for an explicitly writable copy, or generate a manual draft workflow with
`depreach init . --action-sha "$DEPREACH_ACTION_SHA" --python-draft unittest`.

### Update a Python pin and its wheel hash

The same built-in checker accepts a narrow subset of the
[pip requirements format](https://pip.pypa.io/en/stable/reference/requirements-file-format/).
Give every package one exact stable numeric version and one
`--hash=sha256:` value of 64 hex digits. A single backslash can continue
the hash onto the next line. The file may include comments, a UTF-8 BOM
and CRLF or LF line endings. Only the version and digest spans change.

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --releases trusted/pypi.json --output reports/hash-preview
depreach ci work --offline --advisories trusted/osv.json \
  --releases trusted/pypi.json --wheelhouse trusted/wheels \
  --verify-python unittest --apply --output reports/hash-checked
```

1. Include metadata for **every** original pin, unchanged pins and all
   proposed releases. The preview checks the original declarations against
   the selected universal wheels, evaluates constraints and rescans the
   candidate inventory. `requires_wheel_validation` means the proposal
   still needs the actual files. A metadata preview cannot enable a write.
2. Use a disposable working copy for the second command. The checker
   compares the SHA-256 of every archive with the metadata and the
   corresponding declaration. The normalized install manifest on each
   side must match the complete pin set. pip resolves the two sets offline.
   The checker conservatively requires compatibility with Python 3.11.0
   even when the requested target has a later patch version.
3. Check `declared_hashes_verified` in the proposal separately from
   `project_tests`. Matching archives can still break the application.
   An unsuccessful or changed suite prevents both writes and draft delivery.
   The GitHub workflow generated by `init --autofix` uses the same checks
   when it selects this profile.

The limit is 1 MiB, 63 pins and 64 distinct releases across both sets.
Mixed hash modes, duplicate package names, markers, extras, directives
and [multiple allowed archive hashes](https://pip.pypa.io/en/stable/topics/secure-installs/)
stay outside this update profile. Preserve those declarations and regenerate
them with the project's own dependency manager. Use trusted metadata and
archives. A matching digest alone cannot establish publisher identity.

### Built-in Node.js checks

For a Node project with one root `package-lock.json` v3 or a supported
[pnpm lock](#frozen-pnpm-installs-in-the-node-checker), select
`--verify-node`. The checker uses [Node's test runner](https://nodejs.org/docs/latest-v24.x/api/test.html)
in a pinned Linux x64 glibc image with Node 24.22.3. The scanner sets the
same target when checking the original and updated lock.

```bash
docker pull docker.io/library/node@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530
depreach ci work --offline --advisories trusted/osv.json \
  --npm-releases trusted/npm.json --npm-archive-cache trusted/archives \
  --verify-node --output reports/node-checked
```

Supply the [archive cache](NPM.md#reviewed-targets) for **all** installations
on both sides. For online staging remove `--offline`, `--npm-releases`
and `--npm-archive-cache` and pass `--allow-npm --download-npm-archives`.

For npm v3, the checker supports canonical public npm URLs, SHA-512 integrity,
ordinary gzip USTAR archives, production and development dependencies
and nested installation paths. It validates manifests and constraints,
then reconstructs the two trees at the exact locked paths. No npm scripts
run. Workspaces, peers, optional dependencies, overrides, aliases, install
hooks, binaries and nonstandard archive layouts are unsupported. The
checker requires portable ASCII paths and rejects nested `package.json`
files and extended PAX records. Each
tree is limited to 512 packages. Both trees together allow 128 MiB of
compressed archives, 384 MiB of expanded data and 50,000 entries.

The built-in checker selects files named `test`, `test-*`, `*.test`,
`*-test` or `*_test` before the extension. It also checks files under
any `test/` directory, including `test/unit/http.js`. Supported extensions
are `js`, `cjs`, `mjs`, `ts`, `cts` and `mts`. TypeScript tests must run with
[Node's built-in type stripping](https://nodejs.org/docs/latest-v24.x/api/typescript.html).
No transpiler or custom loader is started. The isolated snapshot excludes
hidden entries, `node_modules` and build output directories. Each selected
file must register tests. Empty files, empty suites, duplicate names
within a suite, skips, TODO tests, failures, timeouts and changes to the
set of test IDs all block the update. The evidence covers this specific
runner and dependency tree. Projects needing a build step or a custom
framework can use a separate trusted `--verify-image` checker.

Generate a manual npm or pnpm draft workflow with
`depreach init . --action-sha "$DEPREACH_ACTION_SHA" --node-draft`.

### Frozen pnpm installs in the Node checker

The same `--verify-node` command accepts the single-importer
[pnpm v9 profile](#update-one-shared-pnpm-version) with either no
`packageManager` field or exactly `pnpm@11.25.0`. Use the same Node image
as above. In addition to the application archives for **both** lockfiles,
place the [pnpm 11.25.0 archive](https://registry.npmjs.org/pnpm/-/pnpm-11.25.0.tgz)
in the trusted cache with this filename.

```text
f49d00e1c265c6fe5ac2a8be20625054ba8c5b377617f19e71c5f73c38a8f6fb.tgz
```

The filename is a lookup key. The scanner verifies the pinned SHA-512
from the [release record](https://registry.npmjs.org/pnpm/11.25.0) before
staging the CLI. The checker independently verifies the same digest
before unpacking it. For online staging the explicit
`--allow-npm --download-npm-archives` combination also downloads this CLI.
Run a preview first. Add `--apply` only on a trusted disposable checkout.

```bash
depreach ci work --offline --advisories trusted/osv.json \
  --npm-releases trusted/npm.json --npm-archive-cache trusted/archives \
  --verify-node --output reports/pnpm-node
```

Each side gets a fresh Linux container with external networking disabled.
An internal loopback server serves only the staged packages. The checker
gives pnpm a clean copy of the validated manifest and lock, disables
lifecycle scripts and pnpmfile hooks, and requests a frozen install.
It checks the resulting modules and dependency links and closes the
server before running `node:test`. This local registry does not establish
publisher identity or release age. The test job runs project code, so
keep it separate from untrusted pull request scans.

Both stages together allow 128 MiB compressed, including two copies of
the CLI, and 96 MiB of expanded application archives. Limits include
20,000 entries, 32 MiB per archive and 16 MiB per file. An unavailable
archive, unsupported install feature or differing test suite prevents
the write. `verification.json` records both registry digests.
`node_checks` in `summary.json` links them to the manager, checker, lock
and test suite. A successful proposal records `pnpm_frozen_install`.
Changing either checker script (`check_pnpm.cjs` or `check_node.cjs`)
after verification invalidates the result. Rerun the scan and both
checks before using the proposal.

### Python API migrations

When a dependency update renames a function, supply an independently
reviewed rule in a trusted file outside the source and base checkouts.
Try the preview on synthetic inputs created by the demo.

```bash
depreach demo --extended -o reports/example
depreach ci reports/example/python-app --offline \
  --advisories reports/example/extended-data/python-osv.json \
  --releases reports/example/extended-data/pypi.json \
  --python-migration reports/example/extended-data/rule.json \
  -o reports/migration-preview
```

The rule below matches the exact bytes of the synthetic `app.py`.
Use non-sensitive example values. The test artifact `regression.py`
contains the supplied arguments and expected result.

```json
{
  "schema": 1,
  "purl": "pkg:pypi/demo@1.2.0",
  "target_purl": "pkg:pypi/demo@1.3.0",
  "file": "app.py",
  "sha256": "d30e4bd68d17ac38ef5f6d2d3f85ff41055a6a3a9957cc607add7e16353b102e",
  "module": "demo",
  "old": "old",
  "new": "new",
  "wrapper": "convert",
  "args": ["hello"],
  "expected": "HELLO",
  "reference": "https://example.org/upgrade"
}
```

This mode supports one root `requirements.txt`, one version change and one
root-level Python module up to 256 KiB. The imported name must match the
distribution after normalization. The parser accepts simple synchronous
functions, a single import with an optional alias, and direct calls
inside the selected wrapper. Multiple imports, shadowed names, callbacks,
conditional dispatch and ambiguous uses stop the proposal. Each change
replaces just an attribute name. A second parse checks the syntax tree.
`migration.json` records both digests, the version pair and up to 128 edits.
Line and column are one-based UTF-8 coordinates. Byte ranges include
the BOM if present and use zero-based offsets with an exclusive end.

To write changes in a trusted disposable copy, include `--apply` and the
[built-in Python checker](#built-in-python-checks) with wheel metadata
and verified wheels for both versions. The demo supplies no real wheels.
On each side, an isolated subprocess runs the generated test with a
30-second timeout before the original suite. The checker verifies the
application module origin, one successful case, test hash and matching
original suite identities. These are checks on a trusted project.
The runner cannot attest to the behavior of intentionally deceptive tests.
A failure or unconfirmed result withholds both changes. If a later write
fails, DepReach attempts to restore earlier writes. Keep a clean copy for
recovery. The regression test stays in the artifacts. This mode currently
supports local delivery only. The draft workflow never accepts application
source edits.

## Delivery to a draft pull request

For a supported pnpm project, use [automatic setup](CI.md#automatic-setup-on-github)
or `--node-draft`. The generated job uses `--github-draft` with
`--verify-node --allow-npm --download-npm-archives` and the pinned Node
image. It fetches the [pnpm CLI and package archives](#frozen-pnpm-installs-in-the-node-checker)
before running both frozen installs. Only `pnpm-lock.yaml` can change.
Before contacting GitHub for delivery, DepReach checks the tested
snapshots, lockfiles, registry digests and checker hashes again. Missing
evidence, partial inventory or a failed suite prevents a write.

The custom image template below is for Python and npm. It cannot authorize
a pnpm draft. Use a dedicated, trusted job in the consuming repository
after the action revision is available. Replace
`REVIEWED_COMMIT_SHA` with a reviewed full SHA. Configure a trusted
`DEPREACH_CHECK_IMAGE` repository variable containing a registry reference
pinned by digest. Public registry metadata lookup is enabled explicitly.

```yaml
name: Verified dependency fixes
on:
  workflow_dispatch:
  schedule:
    - cron: '17 5 * * 1-5'
permissions:
  contents: write
  pull-requests: write
concurrency:
  group: depreach-verified-updates
  cancel-in-progress: false
jobs:
  propose:
    if: github.ref_name == github.event.repository.default_branch
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803
        with:
          persist-credentials: false
      - name: Fetch the approved checker by digest
        env:
          CHECK_IMAGE: ${{ vars.DEPREACH_CHECK_IMAGE }}
        run: |
          [[ "$CHECK_IMAGE" =~ ^[a-z0-9._/-]+@sha256:[a-f0-9]{64}$ ]]
          docker pull "$CHECK_IMAGE"
      - uses: akiracrying/DepReach@REVIEWED_COMMIT_SHA
        with:
          allow-pypi: 'true'
          allow-npm: 'true'
          verify-image: ${{ vars.DEPREACH_CHECK_IMAGE }}
          github-draft: 'true'
          github-token: ${{ github.token }}
```

The underlying CLI uses `--github-draft` instead of `--apply`. It checks
the Actions event, default branch, SHA, coverage, registry evidence and
per-file contents. Before writing, it checks the paths, executable bits and
Git blob identities of every included file against the remote base tree
and its proposed changes. Hidden files and other checker exclusions remain
outside that proof. A late ref change can leave a branch or draft behind
even when the job reports a conflict. Inspect that state before retrying.
The [GitHub Git Data API](https://docs.github.com/en/rest/git/trees)
creates a commit for the allowed files. Further changes use
[fast-forward updates](https://docs.github.com/en/rest/git/refs) only.
A matching open draft on `depreach/verified-updates` is reused. A human
handoff, moved base, manually closed PR or unrecognized branch stops the
operation. After merging, remove that automation branch before the next
batch. GitHub operations span several requests. A failure may leave a
branch or an outdated PR description requiring inspection. No force push,
merge, tag or publication is part of the bot.

Use a fresh worker with no unreviewed steps between checkout and scan.
The Git Data check verifies the files being changed. It cannot authenticate
the entire local test tree. The action installs Python dependencies within
the version ranges declared in this checkout. Review those dependencies
and your package source before enabling a write token.

The repository must permit Actions to create pull requests. Follow
[GitHub's workflow trigger rules](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)
when planning review checks. Check branch protection and required approvals
independently. The template is documentation and creates no active schedule.

### Drafts for independent services

The [automatic setup](CI.md#independent-services-in-one-repository)
supplies `project-directory` to the Action and `--project-directory`
to the underlying CLI only in an authorized draft job. These jobs
use a built-in Python or Node.js checker. The checker receives the
service directory alone. Each job may propose one file at that service's
root, either `requirements.txt`, `package-lock.json` or `pnpm-lock.yaml`.
The scanner checks the tested files against the same Git subtree and
prefixes the proposal path with the service directory before creating a
commit. A sibling's files cannot substitute for that subtree.

In [mixed repositories](CI.md#independent-services-in-one-repository),
separate Maven, Go, Cargo, Composer, Bundler, Pub and NuGet jobs use `scan-directory`.
They have read-only permissions and receive no draft token or checker
image. A read-only inventory cannot authorize an update in another service.

The branch is `depreach/verified-updates-` followed by the full SHA-256
of the slash-separated service path. This keeps both the branch and
the draft independent for each service. The PR identifies the tested
directory. A change to a shared API may still affect another service.
Keep integration tests on the whole application before merging.

In the service report, `summary.json` stores `project_directory`.
Manifest paths are service-relative in JSON and repository-relative
in SARIF. `watch` retains this scope. Comparing reports across service
directories leaves findings uncertain. Store reports outside the checkout
or in its excluded `.depreach-ci` directory.

## When there is no verified update

`open-risks.json` keeps the original risk open, distinguishes missing
evidence from a documented lack of a fix and records what to recheck.
Pass `--mitigations trusted/mitigations.json` to attach reviewed operational
guidance. The entry below is fictional.

```json
{
  "schema_version": 1,
  "mitigations": [{
    "purl": "pkg:pypi/demo@1.2.0",
    "advisory": "TEST-1",
    "owner": "payments-platform",
    "upstream": "no_fix_available",
    "review_by": "2027-01-15",
    "reference": "https://example.org/advisories/TEST-1",
    "measures": ["Keep the optional import endpoint disabled until the vendor update is verified."]
  }]
}
```

The review date is inclusive in UTC. An expired or ambiguous entry does
not suppress a finding. Measures are displayed as data. No commands or
remote links are executed. Use `depreach watch` with a refreshed data
source to detect changed fix hints and candidate metadata.

### Disable one reviewed feature flag

Use this only when the application owner has confirmed which feature to
disable and how to check for regressions. Keep two files outside the
checkout, protected from changes by the project and its pull requests.
The first is the current mitigation policy above. The second authorizes
one exact edit for one manifest, installed version and advisory.

For example, the owner might review changing `{"features":{"exporter":true}}`
to `{"features":{"exporter":false}}` in a copy. Replace the three placeholders
below with the 64 lowercase hexadecimal digits of each file's SHA-256.
Hash the original, the reviewed result and the exact policy bytes, retaining
whitespace, line endings and the final newline. Store this rule separately.

```json
{
  "schema_version": 1,
  "manifest": "requirements.txt",
  "purl": "pkg:pypi/demo@1.2.0",
  "advisory": "TEST-1",
  "file": "feature-flags.json",
  "keys": ["features", "exporter"],
  "before_sha256": "<original file digest>",
  "after_sha256": "<reviewed file digest>",
  "mitigations_sha256": "<policy digest>"
}
```

```bash
depreach ci repo -o reports/preview --offline --advisories trusted/osv.json \
  --mitigations trusted/mitigations.json --mitigation-rule trusted/control.json
```

Read `mitigation-control.json`. A `proposed` edit leaves the checkout
unchanged. Only `feature-flags.json` and `config/feature-flags.json` at
the scan root are eligible. The UTF-8 JSON object may occupy up to 128 KiB.
The key path has one to eight literal object keys. Duplicate keys, linked
files and other flag types are rejected. Only the exact boolean token
`true` can become `false`. The command never re-enables a feature.

For a compatibility check, supply a [custom checker](#test-the-project-before-writing)
that exercises the feature's disabled state and the unaffected functionality.
Use a digest-pinned, preloaded image in an isolated Linux runner.

```bash
depreach ci repo -o reports/control --offline --advisories trusted/osv.json \
  --mitigations trusted/mitigations.json --mitigation-rule trusted/control.json \
  --verify-image "$CHECKER" --apply
```

Omit `--apply` to run both checks without writing. An `already_disabled`
result requires the approved final bytes and runs no tests. A missing
or expired approval, a fix hint for the package, stale bytes, failed
checks or a blocking CI policy prevent the edit. Incomplete inventories
also block it, with one exception. Exact Python pins may lack evidence
of the full transitive closure. Conflicting pins and unsupported directives
still block the control. Keep this operation
separate from dependency updates and pull request creation.

Run `depreach demo --extended -o reports/demo` for a working preview.
The fictional policy, rule and advisory snapshot are under
`reports/demo/extended-data/control-*.json`. The original project under
`control-app` still has previews enabled. Inspect `control/index.html`.

Even `applied` records `effect: unverified`. The project passed its checker
in both states. The advisory, SARIF result and risk remain open. Check the
deployed behavior independently and review the policy by its due date.
Supply the current policy to [subsequent SBOM checks](CI.md#recheck-without-a-checkout).
They cannot tell which features are running.
