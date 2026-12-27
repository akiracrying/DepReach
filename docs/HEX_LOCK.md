# Elixir and Erlang dependencies in Mix locks

DepReach discovers `mix.lock` and reads public Hex pins without launching Elixir, evaluating `mix.exs` or downloading packages. A standalone `mix.exs` is reported as a missing lock. This adapter does not read `rebar.lock`.

```sh
depreach ci checkout --offline --advisories evidence/osv.json \
  --fail-on high -o reports/mix
```

Use a trusted [OSV snapshot](CI.md) with the `Hex` ecosystem. The normal [online lookup](CI.md) can send public package names and exact versions to OSV. Keep scans offline when these coordinates are sensitive.

## What appears in the report

Consider `gateway` depending on an application named `local_codec` supplied by the Hex package `public_codec`. If the locked application and package identities agree, the SBOM contains an edge from `gateway` to `public_codec`. The public coordinate `pkg:hex/public_codec@1.2.3` is eligible for advisory matching.

Open `index.html` and expand a finding to see the recorded parents. Each item in `dependency_paths` in JSON and SARIF can include up to eight `locked_parents` and an `omitted_locked_parents` count. Each parent has a component reference and a package URL. The SBOM retains all supported required edges. If several applications use the same release, their component references stay distinct. A recheck rebuilds the parent list from the saved graph.

A lock alone does not establish which dependencies the application selected directly. Root paths stay `unknown` without a [production approval](#approve-a-production-selection). Code reachability stays `unsupported` with `is_reachable: null`. Coverage stays partial when there are public packages. `--require-complete` therefore blocks on coverage gaps. `--omit-dev` cannot separate environments in a raw lock.

For `rebar.lock`, use the [Rebar3 reader](REBAR_LOCK.md). A Rebar3
package entry needs separate public registry approval.

## Approve a production selection

Use this mode to answer which direct dependency introduced an affected
Hex package into a specific production build. Provide one root `mix.lock`,
its sibling `mix.exs` and a protected approval outside the checkout and report.

```sh
depreach ci checkout --mix-build evidence/production.json \
  --offline --advisories evidence/osv.json --fail-on high -o reports/production
```

In a trusted production build, review the actual application aliases, public
registry, versions, archive checksums, direct applications and required
dependency links. Record only the public portion connected to approved
direct dependencies. Exclude replaced, Git, path, private and unselected
applications. Check any overrides, environment-specific configuration
and resolver decisions independently. The scanner reads the manifest
only to hash its bytes. It cannot infer or authenticate those decisions.
Never generate an approval just by copying every pin from an untrusted lock.

The following illustrative receipt uses synthetic checksums. Replace them
with lowercase SHA-256 values for the exact build. Hash both input files
as raw bytes. The outer checksum is the final field of an eight-element
public Hex tuple.

```json
{
  "schema": 1,
  "environment": "prod",
  "lock_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "manifest_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "public_packages": [
    {"app": "local_gateway", "name": "gateway", "version": "2.0.0",
     "outer_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
    {"app": "local_codec", "name": "public_codec", "version": "1.2.3",
     "outer_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
  ],
  "roots": ["local_gateway"],
  "edges": [{"from": "local_gateway", "to": "local_codec"}]
}
```

The report shows `gateway@2.0.0` leading to `public_codec@1.2.3`.
The aliases stay local. Every selected application must be reachable
from an explicit root. List each required public link between selected
applications exactly once. Optional dependencies cannot supply a link.
An optional package can still be selected independently as a direct
dependency. A package under another alias cannot fill a missing edge.
Cycles, repeated edges, stale inputs and mismatched approval data stop
the scan with exit 4. Use this flag once in a dedicated read-only scan.

Only approved pins are matched. The `mix_build` summary records the
selection size, roots, links and digests. Two applications using the
same release retain distinct component references. Paths show the outer
checksum, one shortest route and alternate parents. Paths deeper than
64 steps return `unknown`. Watch and fleet recheck the saved graph and
its selected releases without reading the checkout. Protect the entire
report against replacement. Its internal hashes alone cannot prove origin.

The [native comparison](../tests/test_mix_native.py) checks the selected
graph against a local Mix project in production mode. The test uses
synthetic Hex identities and makes no registry requests.

## Review compiled Elixir calls

The production selection establishes **which packages** the application
uses. To check **which function** a specific entry can call, supply an
independently reviewed set of uncompressed OTP 27 BEAM modules. No Mix
installation is needed on the scanner. DepReach never starts the VM.

1. In a trusted build, verify the entry, code path and exact modules
   selected for this build. Copy the selected files into a separate
   directory such as `evidence/beams/`. Preserve each full compiled
   name, including the `Elixir.` prefix and the `.beam` extension.
2. Verify each file against the build output and map it to one approved
   application alias. Use `null` for first-party code. Two applications
   using one package version remain separate installations.
3. Approve an exported application entry and the exact advisory targets.
   Arity counts arguments. Approving `encode/1` does not cover `encode/2`.
   Store the review alongside the production approval outside the checkout.

For example, replace the placeholders below with lowercase SHA-256 values
of the named files. Use the actual advisory ID for the affected package.

```json
{
  "format": "depreach.elixir.review",
  "schema_version": 1,
  "otp": 27,
  "lock_sha256": "<mix.lock digest>",
  "mix_build_sha256": "<production.json digest>",
  "entry": {"module": "Elixir.Demo.App", "function": "start", "arity": 1},
  "modules": [
    {"module": "Elixir.Demo.App", "app": null, "sha256": "<Elixir.Demo.App.beam digest>"},
    {"module": "Elixir.Sample.Bridge", "app": "local_gateway", "sha256": "<Elixir.Sample.Bridge.beam digest>"},
    {"module": "Elixir.Sample.Codec", "app": "local_codec", "sha256": "<Elixir.Sample.Codec.beam digest>"}
  ],
  "targets": [
    {
      "app": "local_codec", "purl": "pkg:hex/public_codec@1.2.3",
      "advisory": "TEST-Hex", "module": "Elixir.Sample.Codec", "function": "encode", "arity": 1
    }
  ]
}
```

```sh
depreach ci checkout --mix-build evidence/production.json \
  --elixir-beams evidence/beams --elixir-reviewed-targets evidence/review.json \
  --offline --advisories evidence/osv.json --fail-on any -o reports/elixir
```

The [native tests](../tests/test_elixir_calls_native.py) compare the
following cases using the Elixir compiler and OTP disassembler.

| Selected entry or review | Result for `Sample.Codec.encode/1` |
|---|---|
| `Demo.App.start/1` calls private helpers and `Sample.Bridge.forward/1` | `reachable` with five functions and four call sites |
| `Demo.App.other/1` calls only `encode/2` | `no_path_found` within the reviewed modules |
| `Demo.App.optional/1` uses a default argument | `reachable` via both arities of the forwarding function |
| The path needs dynamic apply, a function argument or protocol dispatch | `unknown` without a separate witnessed path |
| The target approval names a different advisory | `unsupported` |

Inspect `elixir_call_evidence` in the finding and SARIF, or expand the
HTML finding. Each step includes the module, function, arity, owner and
BEAM digest. Call offsets start at the first instruction after the `Code`
header. The final function has no outgoing site. Keep reports protected
because they include symbol names. The `elixir_calls` project summary
records the selected modules and limitations. A missing review for another
copy leaves an `unreviewed_instances` gap.

The [shared BEAM limits](REBAR_LOCK.md#beam-limits) apply. This profile
accepts conventional Elixir aliases and lowercase-initial function names,
including a final `?` or `!`. It follows direct local and exported remote
calls, including tail calls. Calls into recognized generated metadata
or protocol machinery leave a gap. The analysis does not infer a runtime
implementation, evaluate arguments or recreate macros. Unsupported
instructions, stale digests or ambiguous modules fail review with exit 4.

The inventory verdict remains separate. A static path cannot establish
runtime execution or exploitability. [Optional ranking](AI_REVIEW.md#rank-build-witnesses)
can prioritize validated paths without changing policy. A `watch` recheck
uses the saved production graph and drops the original call evidence.

## Supported inputs

- A literal map with quoted or plain application keys and [Hex tuples](https://github.com/hexpm/hex/blob/main/lib/hex/utils.ex) of seven or eight fields. Packages need an explicit `hexpm` repository, valid checksum shapes and exact semantic versions. DepReach does not authenticate the lock or compare hashes against downloaded archives.
- Public names start with a lowercase ASCII letter and contain up to 100 lowercase ASCII letters, digits or underscores. Application aliases stay local to the parser. Other registries, unrecognized sources and Git entries produce coverage gaps. Private [Hex namespaces](https://github.com/package-url/purl-spec/blob/main/types/hex-definition.json) and source-qualified package URLs are excluded from public lookups.
- Required edges match the locked application key, public package and repository. Missing entries, mismatches and optional dependencies produce explicit gaps. Dependency requirements are not evaluated.
- [OSV](https://ossf.github.io/osv-schema/) exact version lists, `SEMVER` intervals and bounded `ECOSYSTEM` comparisons are supported. The last follow [Elixir version ordering](https://hexdocs.pm/elixir/Version.html) with at most 14 digits per numeric core or prerelease component. Build metadata does not change precedence.
- Unknown syntax, interpolation, duplicate keys and executable expressions fail the scan. Maximum input size is 16 MiB, with up to 10,000 pins and 50,000 declared dependencies. Supply a supported inventory export when a project needs other syntax.
