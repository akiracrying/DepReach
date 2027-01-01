# Review an Express handler call to a locked npm export

Use the optional [Python API](../scripts/express_package_calls.py) with
the Node parser extra installed. By default it checks a single direct call such as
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

## Choose the installation

Pass `component_ref="auto"` in Python, `--component-ref auto` in routes
or `auto` immediately after the handler in the CI group below. This is
an explicit choice. All other pins remain required. DepReach resolves
the import from the selected handler file against the verified lock tree.
It checks that installation's path, module and reviewed export. CI also
requires the same installation in the matched advisory finding.

For this fixture, the result is identical to selecting
`npm-instance:node_modules/demo`. The report records that concrete
reference throughout. A missing export or unresolved import leaves no
witness, even if another copy has the same name and version. An explicit
reference to the wrong copy is never replaced with the resolved one.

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
  --inventory-sha256 "$INVENTORY_SHA" --component-ref auto \
  --npm-reviewed-targets express-npm-example/targets.json --catalog-sha256 "$CATALOG_SHA" \
  --target-index 1 --npm-archive-cache express-npm-example/cache
```

For real projects, authenticate the catalog digest, inventory digest and
source digest independently. Keep the catalog and cache outside the project.
The inventory digest covers the selected npm inputs and options. A checksum
of the lockfile alone is insufficient. Supply every option above once.
The one-based catalog row identifies the target. Omit `--target`,
sibling pins and FastAPI options.

Expect exit 0 with the locked installation, advisory `TEST-1`, route and
static call from `submit` to `parse` via `read`. Append `--json` for the
unchanged Python result. Selecting
`npm-instance:node_modules/parent/node_modules/demo` instead yields
`unknown` and exit 3. Unsupported reviews also exit 3. Invalid options or
an untrusted catalog exit 2. A cache miss never triggers a download.
This command has no effect on scan findings or policy.

## Bind the call to an offline CI finding

Continue the routes CLI example in the same shell. Create a synthetic OSV
snapshot for the two locked copies and run the scanner with a fresh output
directory.

```bash
python -B - <<'PY'
from pathlib import Path
import json
from tests.test_ci import advisory

with Path("express-npm-example/osv.json").open("x", encoding="utf-8") as stream:
    json.dump([advisory("npm", "demo")], stream)
PY
python -B -m depreach ci express-npm-example/app --offline \
  --advisories express-npm-example/osv.json --output express-npm-example/report \
  --routes express api.js app \
  --route-package submit auto \
  express-npm-example/targets.json "$CATALOG_SHA" auto "$SOURCE_SHA" "$INVENTORY_SHA" \
  express-npm-example/cache
```

Supply one `--route-package` group with eight ordered values. Pass the
handler, installation reference, external catalog, catalog SHA-256, target
index, handler file SHA-256, inventory input SHA-256 and external archive
cache. Both the reference and the index accept `auto` independently.
Use an offline, read-only scan with a local OSV snapshot and the npm
project at the scan root. Select a handler within that package boundary.
Sibling reviews, updates and comparisons require separate invocations.

In CI only, `auto` after the catalog digest selects the sole catalog row
whose versioned PURL and advisory ID match a positive OSV source record
in the scanned root npm project. Unrelated catalog rows, records from
other projects and aliases alone cannot select a target. Selection happens
before tracing the call. If no target or multiple targets qualify, the
review stays `unknown`. To choose explicitly, replace the second `auto`
with a one-based index (`1` for this example). The routes CLI still
requires a numeric index.

Open `summary.md` and look for **Express npm review**. The section appears
only with `--route-package`. It distinguishes a direct static call, two
calls through one local helper, an unknown path and an unsupported review.
The section uses fixed text and omits route names, source paths, advisory
text and commands. Runtime execution and exploitability remain unverified.

The example produces one finding covering two installations.
`summary.json` contains a separate `express_package_review` with the
Python evidence plus `manifest` and `finding_fingerprint` for the
matched row. The report retains the numeric `target_index` and exact
`component_ref`. Only the selected root copy has a static call witness.
The reviewed advisory must identify a matched OSV source record directly.
An alias alone, a different installation, stale pins or an ambiguous
finding yield `unknown` without a linked path. An unsupported review
retains its status. The review leaves findings and policy unchanged.
Adding `--fail-on high` to this example still blocks the scan with exit 1.
Omit the group to keep the original summary format.

## Review a namespace import

The same API, routes CLI and CI selection also accept a static namespace
import. For example, the handler can use the following form.

```js
import express from "express";
import * as codec from "demo";
const app = express();
function submit(req) { codec.parse(req); }
app.post("/items", submit);
```

Select the same reviewed export `parse` and supply the SHA-256 of the
actual handler file, including its import statement. To replay the CLI
examples with this form, start in a fresh directory and change the fixture
import to `from tests.test_express_package_calls import NAMESPACE, example`
and the setup call to `inputs = example(base, NAMESPACE)`. The fixture
includes an extra statement to guard against accidental execution.

The import site records `local: "codec"`. The call records
`local: "codec.parse"` and `callee: "parse"`. Both refer to the same
verified export and installation as a named import. Only a direct,
noncomputed member call on the unshadowed namespace qualifies.
`codec["parse"](req)`, optional chaining, copied bindings, callbacks
and type-only imports yield no witness. CI still evaluates the original
findings even when the static result is `unknown`.

## Select one local helper

Use `via="prepare"` when the registered handler directly calls a named
function in the same file and that function directly calls the reviewed
npm export. The equivalent options are `--via prepare` for `depreach routes`
and `--route-via prepare` for `depreach ci`. Omit the option for the
original direct review. Supply only one simple function name once.

To replay both command examples with this path, use a fresh directory.
In the routes example, import `VIA` alongside `example` and use
`inputs = example(base, VIA)` to pin the helper fixture. Append
`--via prepare --json` to the routes command and `--route-via prepare`
to the CI command. Keep the eight package arguments together. Both
automatic selections in CI still work. Do not mix sibling and package
options. An edited helper invalidates the handler file digest and
yields `unknown` without a linked finding.

```bash
python -B - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory
from scripts.express_package_calls import review
from tests.test_express_package_calls import CALLER, example

caller = CALLER.replace("read(req)", "prepare(req)") + "function prepare(req) { read(req); }\n"
with TemporaryDirectory() as work:
    inputs = example(Path(work), caller)
    inputs["component_ref"] = "auto"
    assert review(**inputs)["status"] == "unknown"
    result = review(**inputs, via="prepare")
    assert result["status"] == "path_found"
    assert [step["name"] for step in result["path"]] == ["submit", "prepare", "parse"]
    assert [edge["local"] for edge in result["calls"]] == ["prepare", "read"]
    print(result["calls"])
PY
```

Select a unique, stable top-level function declaration. A registered
arrow handler can call this function. The helper can call either a named
import or a namespace member. The local edge stays in the application
file. Only the package edge refers to the verified installation.
Definitions and calls are ordered from handler to export, with one-based
lines and zero-based UTF-8 byte columns and offsets. A direct call that
bypasses the selected helper, an extra intermediate function, a shadowed
binding or an indirect callback cannot supply the required two edges.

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
  exact SBOM `component_ref` or `auto`. The review rebuilds this inventory and checks
  a locked dependency path independently of the call path.
- Point `archive_cache` to an existing external DepReach npm archive cache
  covering the lock tree. The verifier checks integrity and extracts fresh
  sources into a temporary directory. It never downloads, installs or runs
  packages. It ignores any existing on-disk node_modules tree.

## Interpretation and limits

The profile requires a complete npm v2/v3 packages table with at most
256 registry installations, no omissions and manifests up to 8 MiB each.
Use ESM JavaScript or first-party TypeScript under the Node 24 strip
resolution profile. Use one named value or namespace import from the bare reviewed
package alongside Express and one direct named function export in an ESM
JavaScript module without imports or other exports. The handler and export
modules each have a 256 KiB limit. The handler and optional
helper share a limit of 4,096 examined call sites.

`path_found` includes the registration, import alias, call and definition
positions, catalog target, archive identity and installation evidence.
`unknown` covers missing evidence, drift, shadowing, callback-only calls,
a different copy or an exhausted bound. Unsupported formats or non-registry
trees can return `unsupported`. No status proves module loading, deployment,
runtime invocation or exploitability. The API leaves `runtime_proven` false
and `is_reachable` null. It changes no scanner verdict or CI policy.

## Reproduce the offline Express corpus

From a trusted checkout with the Node parser extra and test dependencies,
run the [evaluator](../scripts/evaluate_express.py) against the checked-in
[v1 cases](../tests/express_corpus/cases.json).

```bash
python -B -m scripts.evaluate_express
python -B -m pytest -p no:cacheprovider -q tests/test_evaluate_express.py
```

The evaluator creates temporary lockfiles, integrity-pinned archives,
source files and a fixed reviewed export. It never downloads dependencies
or executes the application or packages. Each language includes four
positive combinations of direct or helper calls with named or namespace
imports. Five controls select the wrong same-version installation, point
the export at a missing file, change the pinned caller, shadow the import
or supply an unsupported CommonJS package.

| Language | Denominator | Correct decisions | Incorrect conclusions | Abstentions | Expected uncertainty | Skips |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| JavaScript | 9 | 4 | 0 | 0 | 5 | 0 |
| TypeScript | 9 | 4 | 0 | 0 | 5 | 0 |

JSON includes total and per-language counts plus each expected and actual
result. A correct decision requires the exact ordered definitions and
call sites, byte offsets, import binding and installation identity.
Expected uncertainty requires the specified status and reason. A missing
decision on an expected path counts as an abstention. A different witness
or unexpected conclusion counts as incorrect. I/O skips remain in the
denominator. Incorrect conclusions, abstentions and skips exit 1. Invalid
corpus input exits 2. Use `--cases FILE` for a separate local v1 manifest.

These authored cases measure regression behavior only. They do not measure
production coverage, runtime reachability or exploitability.
