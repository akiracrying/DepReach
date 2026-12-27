# Review PHP static calls across Composer packages

This development feature follows a reviewed public static entry through
PSR-4 classes to a reviewed method in a locked package. Start with one
consistent `composer.json` and `composer.lock`. The ordinary
[Composer inventory](CI.md) works without PHP sources.
Use a separate [Composer patch job](AUTOFIX.md#composer-patch-updates)
to test one compatible lock change. Review calls again after updating
because a new package revision requires fresh source approval.

## Prepare a review outside the checkout

A trusted producer selects source files from a known build. Use a
production autoloader without development rules, class maps or additional
file loaders. Match each library to its locked version and exact source
and distribution reference. This adapter uses the existing Composer graph
reader and supports its GitHub source and distribution pairs. It requires
the Git revision for every supplied package class.

For example, the root maps `App\` to `src/`, while `example/leaf`
maps `Codec\` to `src/` in its own package. The root entry calls
`\Codec\Decoder::read()`. Store each file in a private external directory
as `<sha256>.php`, using the digest of the original bytes. Use paths
relative to each package for the reviewed PSR-4 names. DepReach validates
these names and opens only the hash-named copies.

```bash
set -eu
sources="$(mktemp -d)"
for file in src/Entry.php vendor/example/leaf/src/Decoder.php; do
  digest="$(sha256sum < "$file" | cut -d' ' -f1)"
  cp -- "$file" "$sources/$digest.php"
  printf '%s\n' "$digest"
done
sha256sum composer.lock composer.json
```

Record the verified lowercase digests and revision in `php-review.json`.
The example uses a synthetic advisory. Replace it with the independently
reviewed advisory ID or alias and the corresponding public method.
Use declared spelling in the review. Add the source of each intermediate
class to follow a transitive call.

```json
{
  "schema": 1,
  "lock_sha256": "<lock digest>",
  "manifest_sha256": "<manifest digest>",
  "entry": "App\\Entry::run",
  "files": [
    {
      "purl": "root",
      "class": "App\\Entry",
      "path": "src/Entry.php",
      "sha256": "<entry digest>",
      "reference": null
    },
    {
      "purl": "pkg:composer/example/leaf@1.2.3",
      "class": "Codec\\Decoder",
      "path": "src/Decoder.php",
      "sha256": "<decoder digest>",
      "reference": "<40 lowercase hexadecimal characters>"
    }
  ],
  "targets": [
    {
      "purl": "pkg:composer/example/leaf@1.2.3",
      "advisory": "TEST-LEAF",
      "symbol": "Codec\\Decoder::read"
    }
  ]
}
```

Keep the catalog and sources outside both the inventory and the report.
Protect the approval separately from untrusted pull request artifacts.
The digest checks identify reviewed bytes. Only the producer can establish
that they correspond to the real checkout and class loader.

## Run the scan

Install the extra from a trusted development checkout, then use an inventory
directory containing only the two Composer declarations. The CLI container
includes the grammar. The npm launcher requests it for reviewed PHP scans.
If using `DEPREACH_PYTHON`, install the same extra in that environment.

```bash
python -m pip install '.[php]'
depreach ci inventory --offline --advisories advisories.json \
  --php-reviewed-targets php-review.json --php-sources "$sources" \
  --fail-on high -o reports/php-review
```

The scanner does not start PHP, load application classes, run Composer or
read from `vendor/`. Find the project summary under `php_calls` in
`summary.json`. Open a finding in `index.html` or inspect
`php_call_evidence` in JSON and SARIF. A witness identifies the package
reference and ordered method calls with declaration and call lines.

| Result | Interpretation |
| --- | --- |
| `reachable` | A modeled static call path reaches an approved method. |
| `no_path_found` | The modeled traversal finished without finding a path or a recognized gap. |
| `unknown` | An unresolved edge, dynamic expression or traversal limit prevents a negative. |
| `unsupported` | No reviewed target matches the affected version and advisory. |

## Boundaries

- The reader supports one concrete class per file, direct static calls,
  simple namespace aliases, `self` and selected same-class helpers.
  Class paths must match PSR-4 casing. Method lookup folds ASCII case.
  A typed call requires supported argument types. When a helper may
  throw, fail its return contract or recurse indefinitely, a later call
  cannot establish a path through that helper.
- Ambiguous prefix mappings, changed declarations or references, wrong
  owners and unsupported source layouts invalidate the dedicated review.
  A missing class on a visited call, dynamic include or indirect dispatch
  can leave the review inconclusive. The analyzer cannot model arbitrary
  PHP execution, inheritance, framework routing or user input.
- A review accepts at most 256 source files, 1 MiB per file and 8 MiB
  overall. The walker limits depth to 64, functions to 20,000 and inspected
  edges to 100,000. It saves up to eight witnesses per finding.
- All lockfile findings stay in scope for policy, including development
  packages. Inventory reachability remains `unsupported`. The PHP
  platform, installed files, runtime conditions and exploitability remain
  unverified. A saved-inventory recheck needs a fresh review for call paths.
