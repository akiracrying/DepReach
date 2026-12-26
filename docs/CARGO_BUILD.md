# Which crates did Cargo select?

A lockfile can contain two versions of a crate, a dependency of the build
script, a library used only by tests and an optional Windows dependency.
Use this read-only scan to see which versions are connected to the root
in a **specific Cargo metadata export**. DepReach never starts Cargo or
reads paths named in the export.

## Collect in the trusted build

Use the application's existing trusted job with a populated local cache
or vendor directory. Choose the same target and feature flags as the
build. This example uses default features and a Linux target. Start with
an empty external directory and a checkout with one local root.

```sh
evidence="$(mktemp -d)"
mkdir "$evidence/inventory"
target=x86_64-unknown-linux-gnu
cargo metadata --offline --locked --format-version 1 --filter-platform "$target" \
  > "$evidence/metadata.json"
cp Cargo.lock "$evidence/inventory/"
sha256sum "$evidence/inventory/Cargo.lock" "$evidence/metadata.json"
```

Keep the raw export private. It can contain local paths and arbitrary
package metadata. Retain the command, compiler version, revision and
build identity in the trusted job. Transfer the lock and export as exact
bytes. Line ending conversions change the digests.

## Approve outside the checkout

A trusted reviewer or protected producer records the selected target and
the two verified lowercase SHA-256 values in `build.json`. Replace both
placeholders. Keep this file separate from untrusted inputs.

```json
{
  "schema": 1,
  "target": "x86_64-unknown-linux-gnu",
  "lock_sha256": "<approved lock digest>",
  "metadata_sha256": "<approved export digest>"
}
```

The receipt is an assertion by the producer. Metadata v1 alone cannot
authenticate which platform filter or command was used. Recomputing a
receipt from arbitrary pull request artifacts would lose that assurance.

## Scan on a separate runner

Use the development CLI, an approved receipt and a local OSV snapshot.
The inventory directory contains only `Cargo.lock`. Both supplementary
files must be outside the inventory and report directories.

```sh
depreach ci "$evidence/inventory" --offline --advisories advisories.json \
  --cargo-metadata "$evidence/metadata.json" --cargo-build build.json \
  --fail-on high -o reports/cargo-linux
```

Open `index.html` and expand **Declared Cargo edges**. A renamed import
such as `legacy_codec` can refer to version 1 while the application
uses version 2 separately. A finding for version 1 links only to its
own component reference.

- `summary.json` keeps `projects[].cargo_build` with digests, target,
  root, selected packages and declared edges. Join `ref` with SBOM
  `bom-ref`. The HTML view shows up to 100 edges.
- `findings.json` and SARIF result properties use `cargo_build_evidence`.
  `selected` means the version has a path from the root of this export.
  `not_in_selection` keeps the locked finding visible. Both statuses
  preserve the original policy, dependency paths and inventory coverage.
  A saved-inventory recheck does not restore this external selection.
- An ordinary path has scope `normal`. A build helper and its dependencies
  carry `build`. A path through a test dependency carries `dev` even
  through a build helper. Independent paths can give one crate several
  scopes. Cargo may keep a Windows-only normal declaration next to an
  unconditional test dependency even in a Linux export. DepReach retains
  the test route and marks the conditional route `unknown`. Predicates
  remain labels. The feature lists are metadata unions across uses and
  may contain features from another configuration.
- Neither a selected version nor a feature in the export proves a linked
  executable, active source branch or function call. Inventory reachability
  remains `unsupported`. The partial lock inventory still counts as a
  gap for `--require-complete`.

This adapter requires lock format 3 or 4, one local root, crates.io
dependencies and an unambiguous resolved graph. Workspace members, Git
dependencies, missing nodes, inconsistent version bindings, stale inputs
and unsupported graph shapes fail the dedicated scan. Run ordinary
`depreach ci` without either option for broader lockfile inventory.
With approved compiler features and source hashes, add a
[static Rust call review](RUST_CALLS.md).
Use the separate [Cargo update workflow](AUTOFIX.md#cargo-lock-updates)
to review a proposed repair.
