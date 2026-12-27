# C and C++ package paths with Conan 2

A single release may supply a library for the target system and a tool for the machine doing the build. DepReach presents a separate path and binary identity for each occurrence. Both contexts count toward the CI gate.

## Trusted capture

A Conan recipe is executable Python. Produce these inputs only in an isolated trusted build with a populated local cache. Never run Conan on an untrusted pull request to gather evidence. DepReach itself reads JSON and never starts Conan.

The following [Conan graph command](https://docs.conan.io/2/reference/commands/graph/info.html) uses the existing lock and explicit host and build profiles. Set `EVIDENCE` to an existing protected directory outside the source and report trees.

```sh
conan graph info . --no-remote --lockfile=conan.lock \
  --profile:host=profiles/target --profile:build=profiles/builder \
  --format=json > "${EVIDENCE:?set an external evidence directory}/graph.json"
```

Keep the raw graph private. It may include local paths, private settings and recipe metadata. Review the exact release sources and recipe revisions in the build. Neither a package name nor a cached binary proves that the package came from ConanCenter.

## Approve the public lookup set

Stage the exact `conan.lock` in `inventory/`. Store the export and a separate approval outside that tree. For each distinct public recipe include its full `name/version#revision` once, even when both host and build select it. Exclude the lock timestamp. Reject the input if the origin of any recipe is private or uncertain.

Example `evidence/build.json` with synthetic public identities. Replace the sample identities and both placeholders with reviewed values. Digests are lowercase SHA-256 over exact bytes.

```json
{
  "schema": 1,
  "lock_sha256": "<conan.lock digest>",
  "graph_sha256": "<graph.json digest>",
  "public_recipes": [
    "gateway/1.2.3#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "codec/1.2.3#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  ]
}
```

Protect this approval separately from untrusted changes. Never generate an approval by automatically copying every recipe from the scanned lock. Keep saved reports in trusted storage. Hash checks detect inconsistent copies but do not authenticate the producer.

## Run and interpret

```sh
depreach ci inventory --offline --advisories evidence/osv.json \
  --conan-graph evidence/graph.json --conan-build evidence/build.json \
  --fail-on high -o reports/conan
```

Use the [OSV ConanCenter ecosystem](https://ossf.github.io/osv-schema/) in the snapshot. Live OSV mode sends approved names and versions. Exact lists and compatible SemVer intervals are supported. A range that requires an unmodeled ordering leaves a lookup gap.

For an affected `codec` release, one finding can describe two instances.

| Context | Recorded path | Interpretation |
| --- | --- | --- |
| `host` | application → gateway → codec | Target dependency |
| `build` | application → codec | Tool used by the build |

Open `index.html` for package and recipe revisions. The `conan_build` project summary contains host and build counts and digests. Each finding's `dependency_paths` in JSON and SARIF retains a `conan` object per instance with context, recipe revision, package ID, package revision and configuration digest. SBOM properties preserve these distinctions across `watch` rechecks. Settings and options are hashed together. Only direct edges form paths. A propagated requirement cannot shorten a transitive path.

## Limits

- A lock alone reports `conan_approved_graph_required`. An arbitrary SBOM cannot grant approval for ConanCenter queries. Use one root lock, graph and receipt in a dedicated read-only scan.
- Tested with Conan 2.36.0, lock format 0.5 and an anonymous host consumer. Only exact unscoped requirements and cache binaries with complete revision information are supported. Conflicts within a context, vendored packages, unresolved recipes, skipped nodes, overrides, test requirements and ranges fail the scan.
- Up to 10,000 packages, 50,000 dependency entries including propagated edges and 64 direct edges per path. Each lock and graph is limited to 16 MiB. The receipt is limited to 4 MiB.
- Inventory coverage is partial, `--require-complete` blocks and inventory call status remains `unsupported` with `is_reachable: null`. Add [approved C and C++ objects](CPP_CALLS.md) for a separate static review of Linux x86-64 host calls. The final linked program and runtime behavior remain unverified.
