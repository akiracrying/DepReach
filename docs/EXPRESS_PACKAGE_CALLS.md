# Review an Express handler call to a locked npm export

Use the optional [Python API](../scripts/express_package_calls.py) with
the Node parser extra installed. It checks a single direct call such as
`submit(req) { read(req); }` where the handler module imports
`{ parse as read }` from `"demo"`. For project-local imports see
[Express sibling reviews](EXPRESS_IMPORTS.md).

## Offline example

Run from a trusted source checkout with test dependencies. The
[fixture](../tests/test_express_package_calls.py) creates a disposable
project, a reviewed catalog and a local archive cache. Both copies of
`demo@1.0.0` have identical bytes. The application resolves the root copy.

```bash
python -B - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory
from scripts.express_package_calls import review
from scripts.npm_paths import instance_ref
from tests.test_express_package_calls import example

with TemporaryDirectory() as work:
    inputs = example(Path(work))
    result = review(**inputs)
    assert result["status"] == "path_found"
    assert result["calls"][0]["local"] == "read"
    print(result["installation"], result["path"], result["calls"])
    inputs["component_ref"] = instance_ref("node_modules/parent/node_modules/demo")
    assert review(**inputs)["status"] == "unknown"
PY
```

## Review a package from the routes CLI

Run from the trusted checkout. For this disposable example only, create
the same two-copy fixture under a new directory and read its three pins.

```bash
python -B - <<'PY'
from pathlib import Path
from tests.test_express_package_calls import example

base = Path("express-npm-example")
base.mkdir()
inputs = example(base)
with (base / "pins").open("x", encoding="ascii", newline="\n") as stream:
    print(inputs["source_sha256"], inputs["inventory_sha256"], inputs["catalog"].sha256, file=stream)
PY
read -r SOURCE_SHA INVENTORY_SHA CATALOG_SHA < express-npm-example/pins
python -B -m depreach routes express-npm-example/app --framework express \
  --source api.js --app app --handler submit --source-sha256 "$SOURCE_SHA" \
  --inventory-sha256 "$INVENTORY_SHA" --component-ref npm-instance:node_modules/demo \
  --npm-reviewed-targets express-npm-example/targets.json --catalog-sha256 "$CATALOG_SHA" \
  --target-index 1 --npm-archive-cache express-npm-example/cache
```

For real projects, authenticate the catalog digest, inventory digest and
source digest independently. Keep the catalog and cache outside the project.
The inventory digest covers the selected npm inputs and options. A checksum
of the lockfile alone is insufficient. Supply every option above once.
The one-based catalog row identifies the target. Omit `--target`, `--via`,
sibling pins and FastAPI options.

Expect exit 0 with the locked installation, advisory `TEST-1`, route and
static call from `submit` to `parse` via `read`. Append `--json` for the
unchanged Python result. Selecting
`npm-instance:node_modules/parent/node_modules/demo` instead yields
`unknown` and exit 3. Unsupported reviews also exit 3. Invalid options or
an untrusted catalog exit 2. A cache miss never triggers a download.
This command has no effect on scan findings or policy.

## Trusted inputs

For a real review supply all arguments explicitly. Keep the checkout and
archive cache immutable during analysis. Pick the target and installation
independently of the scanned code.

- `root` is the project directory. Supply its relative `source`, expected
  raw file `source_sha256`, Express binding `app` and registered `handler`.
- Load the trusted `catalog` with `scripts.node_reviewed.load_reviewed`.
  Select a one-based `target_index`. The catalog pins an advisory, exact
  versioned PURL, relative module, exported function name, declaration byte
  offset and SHA-256 values for the declaration and entire module.
- Supply `inventory_sha256` from the trusted default
  `scripts.npm_inventory.read_npm_inventory(root)["input_sha256"]` and the
  exact SBOM `component_ref`. The review rebuilds this inventory and checks
  a locked dependency path independently of the call path.
- Point `archive_cache` to an existing external DepReach npm archive cache
  covering the lock tree. The verifier checks integrity and extracts fresh
  sources into a temporary directory. It never downloads, installs or runs
  packages. It ignores any existing on-disk node_modules tree.

## Interpretation and limits

The profile requires a complete npm v2/v3 packages table with at most
256 registry installations, no omissions and manifests up to 8 MiB each.
Use ESM JavaScript or first-party TypeScript under the Node 24 strip
resolution profile. Use one named value import from the bare reviewed
package alongside Express and one direct named function export in an ESM
JavaScript module without imports or other exports. The handler and export
modules each have a 256 KiB limit. At most 4,096 handler calls are examined.

`path_found` includes the registration, import alias, call and definition
positions, catalog target, archive identity and installation evidence.
`unknown` covers missing evidence, drift, shadowing, callback-only calls,
a different copy or an exhausted bound. Unsupported formats or non-registry
trees can return `unsupported`. No status proves module loading, deployment,
runtime invocation or exploitability. The API leaves `runtime_proven` false
and `is_reachable` null. It changes no scanner verdict or CI policy.
