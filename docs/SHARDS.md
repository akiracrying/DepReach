# Verify Crystal dependencies with Shards

DepReach checks a production selection from Shards 0.20.0. Use a protected
export to tie public GitHub commits to the manifests used for resolution.
The scanner never runs Shards, loads Crystal files or follows local paths.
A plain `shard.lock` scan reports counts and unknown origins.

## Run a dedicated job

Use a clean project directory with `shard.yml` and `shard.lock` at its
root before running `shards install`. If the job already has packages
in `lib/`, use a separate staging directory with only the original
`shard.yml` and `shard.lock` after checking that no overrides apply.
Nested manifests in `lib/` can otherwise introduce extra inputs.
Keep the approval, [local catalog](PURL_ADVISORIES.md) and report outside
the checkout. Use one job per project.

```sh
depreach ci app --offline --purl-advisories catalog.json \
  --shards-build build.json --fail-on high -o reports/shards
```

Inspect `reports/shards/index.html` for the commit, the production path,
the manifest digest and the selector type. For two parents sharing a
dependency, inspect the alternate parent on the final step. The advisory
matches the commit. The shard version remains separate in the path.

## Prepare a protected selection

1. In a trusted build, record the root manifest and lock bytes, the
   production selection without overrides and the exact `shard.yml` at
   each selected public commit. Check the build environment for
   `SHARDS_OVERRIDE` and exclude any project with an override.
2. Verify each origin and resolve each selected ref to its full commit
   independently. For a release, verify the commit of the version tag.
   A tag can move. Retain the observed binding from the build.
3. Save the root file hashes and package records as a protected JSON
   document. Each child manifest is its exact UTF-8 text including
   line endings. Protect this input separately from the service code.
   A digest of a submitted file alone cannot authenticate its origin.

The [lock format](https://github.com/crystal-lang/shards/blob/v0.20.0/src/lock.cr)
stores a flat selection. DepReach checks each edge against the parent
manifest. It applies the following restrictions to the
[Git resolver](https://github.com/crystal-lang/shards/blob/v0.20.0/src/resolvers/git.cr)
and [version requirements](https://github.com/crystal-lang/shards/blob/v0.20.0/src/versions.cr).

| Parent request | Locked version | Approved selector |
| --- | --- | --- |
| Version constraint or no selector | `1.2.3` | Tag `v1.2.3` bound to a reviewed commit. Every numeric requirement must match. |
| Explicit `tag` or `branch` | `1.2.3+git.commit.<commit>` | Same kind and ref name, with the exact commit from the suffix. |
| Explicit `commit` | `1.2.3+git.commit.<commit>` | Same full commit in the request, lock and package URL. |

Use `github: acme/demo` or explicit `git: https://github.com/acme/demo.git`.
The lock must contain the canonical lowercase HTTPS GitHub URL ending
in `.git`. Use 40 lowercase hexadecimal digits for each commit. An
explicit tag without a matching lock suffix falls outside this profile
even if the native installation check accepts it.

## Try a shared transitive dependency

These sample files use fictional commits. Save the YAML as UTF-8 with
LF endings. A single newline ends the root manifest. Include one blank
line after the final lock entry.

`app/shard.yml`

```yaml
name: application
version: 1.0.0
dependencies:
  left:
    github: acme/left
    version: "1.0.0"
  right:
    github: acme/right
    version: "1.0.0"
```

`app/shard.lock`

```yaml
version: 2.0
shards:
  demo:
    git: https://github.com/acme/demo.git
    version: 1.0.0

  left:
    git: https://github.com/acme/left.git
    version: 1.0.0

  right:
    git: https://github.com/acme/right.git
    version: 1.0.0

```

`build.json`

```json
{
  "schema": 1,
  "lock_sha256": "6bb52379b30ff1d3f0ee62ccbb005c4d1ee18496b8e141f80d94af223c1f8080",
  "manifest_sha256": "e0881073fcfe549339298f1027382e90c90ed6d17ce1b293992208086971e3af",
  "shards_version": "0.20.0",
  "production": true,
  "overrides": false,
  "packages": [
    {
      "name": "demo",
      "purl": "pkg:github/acme/demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "manifest": "name: demo\nversion: 1.0.0\n",
      "selector": {
        "kind": "tag",
        "value": "v1.0.0"
      }
    },
    {
      "name": "left",
      "purl": "pkg:github/acme/left@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "manifest": "name: left\nversion: 1.0.0\ndependencies:\n  demo:\n    github: acme/demo\n    version: \"~> 1.0\"\n",
      "selector": {
        "kind": "tag",
        "value": "v1.0.0"
      }
    },
    {
      "name": "right",
      "purl": "pkg:github/acme/right@cccccccccccccccccccccccccccccccccccccccc",
      "manifest": "name: right\nversion: 1.0.0\ndependencies:\n  demo:\n    github: acme/demo\n    version: \">= 1.0.0, < 2.0.0\"\n",
      "selector": {
        "kind": "tag",
        "value": "v1.0.0"
      }
    }
  ]
}
```

`catalog.json`

```json
{
  "format": "depreach.purl.advisories",
  "schema_version": 1,
  "records": [
    {
      "registry": "https://github.com",
      "purl": "pkg:github/acme/demo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "severity": "HIGH",
      "id": "TEST-DEMO",
      "summary": "Authored commit advisory",
      "references": [
        "https://example.invalid/advisory"
      ]
    }
  ]
}
```

The scan above exits with code `1` because `demo` matches a high
severity advisory. Both parents reach it in the dependency graph.
The sample catalog leaves both parents unassessed. To recheck the same
snapshot, use the following command. Expect code `3` for the coverage gaps.

```sh
depreach watch reports/shards --previous-advisories catalog.json \
  --offline --purl-advisories catalog.json -o reports/shards-recheck
```

## Limits

- Use lock format `2.0` with `version` before `shards`. Keep the lock
  within 1 MiB and 512 entries, each manifest within 128 KiB and 512
  declarations and the approval within 8 MiB. The production graph
  allows up to 4,096 declarations.
- Use stable numeric `x.y.z` versions. Supported requirements include
  numeric comparisons, `*`, `~>` and comma conjunctions. Keep YAML
  scalars on one line. Overrides, scripts, ambiguous keys, lock comments,
  YAML aliases and unsupported fields are refused.
- Only approved production links contribute paths. The report counts
  root development declarations, unapproved sources and local entries
  separately. It omits unapproved identities and hashes selector values.
  Short names can still be guessed from hashes.
- Installation and execution remain unverified. Reachability stays
  `unsupported` with `is_reachable: null`. Coverage remains partial,
  so `--require-complete` blocks a pass. No automatic patch applies.
