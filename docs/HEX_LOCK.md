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

A lock does not establish which dependencies the application selected directly. Root paths stay `unknown` and code reachability stays `unsupported` with `is_reachable: null`. Coverage stays partial when there are public packages. `--require-complete` therefore blocks on coverage gaps. `--omit-dev` cannot separate environments in this format.

For `rebar.lock`, use the [Rebar3 reader](REBAR_LOCK.md). A Rebar3
package entry needs separate public registry approval.

## Supported inputs

- A literal map with quoted or plain application keys and [Hex tuples](https://github.com/hexpm/hex/blob/main/lib/hex/utils.ex) of seven or eight fields. Packages need an explicit `hexpm` repository, valid checksum shapes and exact semantic versions. DepReach does not authenticate the lock or compare hashes against downloaded archives.
- Public names start with a lowercase ASCII letter and contain up to 100 lowercase ASCII letters, digits or underscores. Application aliases stay local to the parser. Other registries, unrecognized sources and Git entries produce coverage gaps. Private [Hex namespaces](https://github.com/package-url/purl-spec/blob/main/types/hex-definition.json) and source-qualified package URLs are excluded from public lookups.
- Required edges match the locked application key, public package and repository. Missing entries, mismatches and optional dependencies produce explicit gaps. Dependency requirements are not evaluated.
- [OSV](https://ossf.github.io/osv-schema/) exact version lists, `SEMVER` intervals and bounded `ECOSYSTEM` comparisons are supported. The last follow [Elixir version ordering](https://hexdocs.pm/elixir/Version.html) with at most 14 digits per numeric core or prerelease component. Build metadata does not change precedence.
- Unknown syntax, interpolation, duplicate keys and executable expressions fail the scan. Maximum input size is 16 MiB, with up to 10,000 pins and 50,000 declared dependencies. Supply a supported inventory export when a project needs other syntax.
