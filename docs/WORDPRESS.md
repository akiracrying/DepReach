# WordPress plugins and themes

Use a normalized inventory from one site and a separately protected
approval of WordPress.org releases. DepReach reads JSON. It never connects
to the site, starts WordPress, executes PHP or installs an extension.
Supply advisory data separately. A finding describes an installed version.
Activation and dependency declarations cannot establish that the affected
code runs.

## Try a local example

Start in an empty directory with DepReach installed. Save the following
as `example.py`. The example creates synthetic data for both sides of the
check. In production the reviewer must verify the origins and selected
versions independently before approving the exact inventory bytes.

```python
from hashlib import sha256
import json
from pathlib import Path

def write(path, value):
    Path(path).write_bytes((json.dumps(value, indent=2) + "\n").encode("utf-8"))

Path("inventory").mkdir()
rows = [
    dict(kind="plugin", slug="viewer", version="2.0", status="active", requires=["reader"]),
    dict(kind="plugin", slug="reader", version="1.0", status="inactive", requires=[]),
    dict(kind="theme", slug="reader", version="1.0", status="active", requires=[]),
    dict(kind="plugin", slug="private-demo", version="custom", status="active", requires=[]),
]
path = Path("inventory/wordpress-inventory.json")
write(path, {"schema": 1, "extensions": rows})
write("approval.json", {
    "schema": 1, "inventory_sha256": sha256(path.read_bytes()).hexdigest(),
    "packages": [
        dict(kind="plugin", slug="viewer", version="2.0", root=True,
             origin="https://wordpress.org/plugins/viewer/"),
        dict(kind="plugin", slug="reader", version="1.0", root=False,
             origin="https://wordpress.org/plugins/reader/"),
        dict(kind="theme", slug="reader", version="1.0", root=True,
             origin="https://wordpress.org/themes/reader/"),
    ],
})
write("osv.json", [{
    "id": "TEST-1",
    "affected": [{
        "package": {"ecosystem": "WordPress:Plugin", "name": "reader"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}],
    }],
}])
```

Run these commands separately. Expect exit code `1` from the finding
policy and `0` from the unchanged advisory refresh.

```sh
python example.py
depreach ci inventory --wordpress-build approval.json \
  --offline --advisories osv.json --fail-on any -o reports/scan
depreach watch reports/scan --previous-advisories osv.json \
  --offline --advisories osv.json -o reports/recheck
```

In `reports/scan/index.html` follow `viewer` to the inactive plugin
`reader`. The active theme also has slug `reader` and version `1.0`.
Only the plugin matches. The fourth entry contributes to the count of
unapproved installations. Its name is excluded from lookups and reports.

Compare `summary.json`, `findings.json` and `results.sarif`. In each
dependency path, `wordpress` gives the kind, activation status and
installation root flag. Each step retains that context. Unrooted
installations remain eligible for matching and can have recorded parents
without a root path. In a cycle the report flags incomplete resolution.
The inventory stays partial, so `--require-complete` can block the build.
Call reachability stays `unsupported` with `is_reachable: null`. Fixed
versions are advisory hints. This profile does not perform upgrades.

## Prepare a protected scan

1. Stage only `wordpress-inventory.json` under the scan root. Use the
   exact schema in the example with up to 2,048 extensions and 8,192
   declarations in 16 MiB. Keep private names and the source export
   inside your trust boundary. Without `--wordpress-build` discovery
   reports anonymous counts only.
2. Normalize trusted deployment records. Use the slug for `slug` and
   the exact installed version string. For [plugins](https://developer.wordpress.org/cli/commands/plugin/list/)
   use `active`, `active-network` or `inactive`. For [themes](https://developer.wordpress.org/cli/commands/theme/list/)
   use `active`, `parent` or `inactive`. Exclude drop-ins and must-use
   plugins. Keep at most one active theme and one parent. Each pair of
   kind and slug must be unique.
3. Populate `requires` using [Requires Plugins](https://developer.wordpress.org/plugins/plugin-basics/header-requirements/)
   for plugins or the single [Template](https://developer.wordpress.org/themes/core-concepts/main-stylesheet/)
   for a child theme. Use an empty list for no declarations. Dependencies
   can link only within a kind. Missing and private targets count as
   unresolved. Do not infer roots or links from activation.
4. Keep the approval outside the input and output directories. Bind its
   `inventory_sha256` to the original bytes. List only independently
   verified public releases and the exact directory URLs shown above.
   Mark the installation roots explicitly. An origin string and a hash
   cannot authenticate a producer. Protect the approval and the reports
   separately. A changed inventory needs a fresh review.

## Advisory scope

Use an [OSV](https://ossf.github.io/osv-schema/) snapshot as above. With
`--source osv` in network mode the service receives the approved
ecosystem, slug and version. Coverage depends on the source. VDB does
not supply this profile. Plugin and theme lookups use `WordPress:Plugin`
and `WordPress:Theme` respectively. Bare `WordPress` records leave a
scope gap for the same slug. Core records cannot match extensions.

The local identity uses a generic package URL such as
`pkg:generic/wordpress/reader@1.0?extension=plugin&registry=wordpress.org`.
A conflicting package URL cannot authorize a match. An imported SBOM
alone cannot authorize the public registry. Approved slugs contain
lowercase ASCII letters or digits separated by single hyphens, at most
128 characters. Use one to eight dot-separated numeric version parts,
at most nine digits each and no leading zeros except `0`. Explicit
versions and `ECOSYSTEM` ranges use the numeric subset of
[PHP version comparison](https://www.php.net/manual/en/function.version-compare.php).
In particular, `1.0` precedes `1.0.0`. `SEMVER` intervals require numeric
triples. Inspect `lookup_issues` for unsupported versions and ranges.
