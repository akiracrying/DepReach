# Erlang dependencies in Rebar3 locks

DepReach discovers `rebar.lock` alongside Mix projects. A plain scan counts
application pins, package entries, other sources and level-zero pins. It
keeps application aliases and package names out of public advisory queries.
It never evaluates `rebar.config`, `rebar.config.script` or Erlang terms.

The [Rebar3 package resource](https://github.com/erlang/rebar3/blob/main/apps/rebar/src/rebar_pkg_resource.erl)
drops the repository configuration when it creates a lock entry. The
[lock writer](https://github.com/erlang/rebar3/blob/main/apps/rebar/src/rebar_config.erl)
stores checksums under the **application alias**. A public package and
an internal one can share the same name. The lock cannot establish
which registry supplied the package.

## Check public Hex packages

Use an independently approved receipt from an isolated build. Confirm which
packages came from public hex.pm, the selected versions, application aliases
and archive checksums. Compare the observed **outer** SHA-256 with the
`pkg_hash_ext` entry for that alias. A matching `pkg_hash` value alone
is insufficient. Never approve a package solely because a lock names it.
Keep private aliases and the receipt in protected storage.

For example, the application directly selects `gateway` and the gateway
selects a codec. The build calls the applications `entry_alias` and
`codec_alias`. The following illustrates `evidence/build.json`. Replace
the placeholder digests with 64 lowercase hexadecimal digits. Hash the
exact `rebar.lock` bytes for `lock_sha256`.

```json
{
  "schema": 1,
  "lock_sha256": "<rebar.lock digest>",
  "public_packages": [
    {
      "app": "entry_alias",
      "name": "gateway",
      "version": "1.0.0",
      "outer_sha256": "<gateway archive digest>"
    },
    {
      "app": "codec_alias",
      "name": "public_codec",
      "version": "1.2.3",
      "outer_sha256": "<codec archive digest>"
    }
  ],
  "edges": [
    {"from": "entry_alias", "to": "codec_alias"}
  ]
}
```

List only public packages. The scanner can retain different applications
for the same release. Their component references stay distinct. The same
public name and version cannot have conflicting archive digests.

### When to include edges

The lock records a level, where zero identifies a direct selection.
Two packages can be one level apart and still have no dependency on
each other. Use `edges` only when a trusted build establishes the selected
relationships between applications. Include a complete graph over the
approved instances. Each path must start at a level-zero pin and each
shortest path must agree with the recorded level. Duplicate edges,
cycles, missing applications and unapproved endpoints fail validation.

If the graph is unavailable, **omit the edges field**. The scanner still
checks approved versions. It reports direct paths for level-zero pins
and an unknown path for each transitive pin. An empty list explicitly
declares that there are no edges between selected packages.

## Run and read the results

Stage a single `rebar.lock` in `inventory/`. Keep the receipt and an
[offline advisory snapshot](CI.md) outside it. Choose a new report directory.

```sh
depreach ci inventory --offline --advisories evidence/osv.json \
  --rebar-build evidence/build.json --fail-on any -o reports/rebar
```

- `summary.json` records `rebar_counts` and, when approved, `rebar_build`
  with lock, receipt and selection digests. The selection digest checks
  consistency when [rechecking a saved report](CI.md#recheck-without-a-checkout). Retain the
  original protected build for provenance.
- `index.html` shows direct and transitive pins alongside the available
  paths. In `findings.json` and SARIF, inspect `dependency_paths` for
  `rebar_level`, `outer_sha256` and the component reference. A package
  path cannot establish which Erlang functions run. Call analysis stays
  `unsupported` with `is_reachable: null`.
- With no approved public identities, a standalone scan exits with code 3.
  A valid selection retains partial coverage. `--require-complete` therefore
  blocks. Without it, the ordinary advisory gate applies. Contradictory inputs
  fail the scan with code 4.

## Limits

The bounded reader handles literal package tuples in untagged lists and
Rebar3 lock formats 1.1.0 and 1.2.0. Legacy packages without outer checksums
cannot be approved. Supported Git, Git subdirectory and Mercurial entries
are counted as other sources. Unknown expressions and unsupported syntax
fail closed. The scanner does not fetch packages or authenticate archives.

Use at most 16 MiB per lock or approval, 10,000 pins, levels 0 through
63 and 50,000 edges including root links. Projects using `mix.lock` have
a [separate Hex reader](HEX_LOCK.md) for registry information and recorded
parents.
