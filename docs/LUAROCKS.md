# Inspect Lua dependencies with LuaRocks

DepReach reads `luarocks.lock` as a literal table. It never evaluates the lock, loads a rockspec or runs Lua. The lock supplies versions by scope. It cannot say which dependencies a project selected directly, which rock required another or where each release came from. A scan without an approval reports counts and leaves identities unverified.

## Reproduce a transitive match

Save this authored example as `inventory/luarocks.lock` with UTF-8 encoding, LF line endings and a final newline. The approval covers those exact bytes.

```text
return {
   dependencies = {
      gateway = "1.0-1",
      ["team/codec"] = "1.2.3-2",
   },
}
```

Save the following as `approval.json` outside the checkout. In CI, a trusted reviewer must independently verify the public source, exact revision, scope, roots and direct requirements from build records. A digest only binds the supplied bytes. Keep the approval out of reach of pull requests.

```json
{
  "schema": 1,
  "lock_sha256": "60808c60301ca0803544a4126f1c87e843b2fc5428b15042b6d3d0d4a0ef8194",
  "registry": "https://luarocks.org",
  "packages": [
    {
      "purl": "pkg:luarocks/gateway@1.0-1",
      "scope": "dependencies",
      "root": true,
      "dependencies": [{"name": "team/codec", "requirement": "~> 1.2, >= 1.2.3-2"}]
    },
    {
      "purl": "pkg:luarocks/team/codec@1.2.3-2",
      "scope": "dependencies",
      "root": false,
      "dependencies": []
    }
  ]
}
```

Use a separate [local advisory catalog](PURL_ADVISORIES.md). Save this synthetic record as `catalog.json` and make a copy named `next.json` with `HIGH` changed to `CRITICAL`.

```json
{
  "format": "depreach.purl.advisories",
  "schema_version": 1,
  "records": [
    {
      "registry": "https://luarocks.org",
      "purl": "pkg:luarocks/team/codec@1.2.3-2",
      "id": "LOCAL-1",
      "severity": "HIGH",
      "summary": "Example",
      "references": ["https://example.invalid/advisory"]
    }
  ]
}
```

Run the two commands separately. The scan exits 1 because the policy catches the finding. The recheck reports a severity change and exits 3 because the catalog has no record for `gateway`.

```sh
depreach ci inventory --luarocks-build approval.json --offline \
  --purl-advisories catalog.json --fail-on any -o reports/luarocks
depreach watch reports/luarocks --previous-advisories catalog.json \
  --offline --purl-advisories next.json -o reports/rechecked
```

Open `reports/luarocks/index.html`. The runtime path leads from `gateway` to `team/codec` revision 2. A record for revision 1, an unqualified `codec` or a different namespace cannot match. A known parent without a reviewed root leaves the full path unknown.

## Scope and gaps

- `dependencies`, `build_dependencies` and `test_dependencies` form separate graphs. Select the same release in two scopes to keep two component references under one exact advisory. Every parent link stays in its scope. A tool-only copy cannot complete an application path.
- `dependencies: null` means the list is unavailable. An empty array records a reviewed leaf. Missing, unapproved and interpreter dependencies contribute gaps. Known locked versions must satisfy the recorded requirements, even for excluded copies. Unapproved names are omitted from the saved graph.
- Require a lowercase name, any explicit namespace, a numeric version and a positive rockspec revision. Never infer a namespace discarded by the lock writer. LuaRocks can supply interpreter and bundled modules. Exclude bundled modules from public approvals unless the selected release has independent registry evidence. The `lua` interpreter is never a rock selection.
- The [native checks](../tests/test_luarocks_native.py) compare authored locks and numeric requirements with [LuaRocks 3.13.0](https://github.com/luarocks/luarocks/tree/v3.13.0/src/luarocks). Bare versions mean equality. `1.2` and `1.2.0` have different component counts for equality. Ordering pads missing components with zeros. `~> 1.2` matches the numeric prefix. Advisory lookup always requires the exact locked spelling and revision.
- Supply one lock at the root. The reader accepts up to 16 MiB, 10,000 entries and 50,000 declared links. Numeric components have at most nine digits. Prereleases, comments, executable expressions, ambiguous bare and qualified copies in the same scope, conflicting constraints and selected cycles fail validation. Coverage remains partial. Call status is `unsupported` with `is_reachable: null`. No automatic repair is proposed.
