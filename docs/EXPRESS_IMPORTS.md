# Review a direct Express call across two files

Use `depreach routes` or `scripts.express_imports.review` with the DepReach
`node` extra installed. CI can include this optional evidence in its summary.
It reads two explicit files without running application code, loading npm
packages or searching directories. Keep the report local if route names or
source locations are private.

## Review a sibling export from the CLI

For the exact LF-terminated JavaScript bytes in the example below, place
`api.js` and `util.js` in the same project directory and run from there.

```bash
depreach routes . --framework express --source api.js --app app \
  --handler submit --target parse --target-source util.js \
  --source-sha256 d373a43989267ad578e983561ebc7d61974b2992e523e870fe9f43327f210c85 \
  --target-sha256 09339abe5ac82c97bec32ec576dd8928d14a2a95c7bceeb62d446b125ba35fbe \
  --target-start-byte 7
```

Use the exported name `parse` even when the handler calls its alias `read`.
The offset counts bytes from the start of the target file to the declaration.
Supply one of each option shown, including both independent lowercase hashes.
Omit all four sibling options for the existing same-file review.

- Exit 0 reports `path_found` with the route, call and export locations.
- Exit 3 reports `unknown` with reasons, including source drift or a changed
  declaration offset. Review the intended revision before changing pins.
- Exit 2 indicates invalid arguments, such as a partial selection, repeated
  pin, unsupported file pair or FastAPI injection flags.

Append `--json` for the unchanged Python API result. Both review outcomes
leave `runtime_proven` false.

## Include the review in an offline CI summary

Use the same LF-terminated example files in a project with a supported
dependency manifest. From the project root, select a local advisory snapshot
and a fresh output directory outside the project.

```bash
depreach ci . --offline --advisories ../advisories.json --output ../ci-review \
  --routes express api.js app --route-target parse \
  --route-import submit util.js \
  d373a43989267ad578e983561ebc7d61974b2992e523e870fe9f43327f210c85 \
  09339abe5ac82c97bec32ec576dd8928d14a2a95c7bceeb62d446b125ba35fbe 7
```

Supply `--route-import` once with the handler, sibling path, caller SHA-256,
sibling SHA-256 and zero-based declaration byte offset, in that order.
Both paths are relative to the scan root. A partial group, a duplicate group
or a FastAPI selection fails argument validation before scanning.

Read `express_import_review` in `summary.json` for the raw sibling review.
Expect `path_found` for this pair and `unknown` if either file drifts.
`route_discovery` still lists registrations. The export is never treated
as a same-file target in this mode. Omit the group for the original local
target review and no extra field. Neither outcome changes the CI exit code,
links a route to a finding or establishes runtime exploitability.

### Require a local helper in CI

Use the [helper example](#review-one-named-local-helper-in-python) files
in a project with a dependency manifest and a local advisory snapshot.
Select the helper explicitly with `--route-via` once.

```bash
depreach ci . --offline --advisories ../advisories.json --output ../ci-helper \
  --routes express api.js app --route-target parse --route-via prepare \
  --route-import submit util.js \
  6163d0dc2eeabaf9039ea670e10ee401d5ba825f8f35df664f1b2372b2df14f7 \
  09339abe5ac82c97bec32ec576dd8928d14a2a95c7bceeb62d446b125ba35fbe 7
```

In `summary.json`, `express_import_review.path` lists `submit`, `prepare`
and `parse` in order. The two entries in `calls` preserve the local names
`prepare` and `read`. The review retains both file hashes. Source drift or
a shadowed helper yields `unknown` without changing the scan decision.
Omit `--route-via` to check only direct imports. This option requires
the complete pinned Express import group.

## Offline examples

Run this script from a trusted checkout. It writes only the example files
inside a temporary directory. The script owns the expected bytes and derives
the two SHA-256 values and the exact declaration offset from those bytes.
For a real review, pass independently captured identities from the intended
revision. Hashing arbitrary current files cannot establish their provenance.

```python
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.express_imports import review

js = b'''import express from "express";
import { parse as read } from "./util.js";
const app = express();
function submit(req) { read(req); }
app.post("/items", submit);
'''
ts = b'''import express from "express";
import { parse } from "./util.ts";
const app = express();
const router = express.Router();
const submit = async (req: Request) => parse(req);
router.post("/items", submit);
app.use("/v1", router);
'''
for ext, caller, sibling in [
    ("js", js, b"export function parse(req) {}\n"),
    ("ts", ts, b"export function parse(req: Request) {}\n"),
]:
    with TemporaryDirectory() as work:
        root = Path(work)
        source, target_source = "api." + ext, "util." + ext
        (root / source).write_bytes(caller)
        (root / target_source).write_bytes(sibling)
        selection = dict(source=source, app="app", handler="submit",
                         target_source=target_source, target="parse",
                         target_start_byte=sibling.index(b"function parse"),
                         source_sha256=sha256(caller).hexdigest(),
                         target_sha256=sha256(sibling).hexdigest())
        report = review(root, **selection)
        assert report["status"] == "path_found"
        print(report["routes"][0]["route"], report["path"], report["calls"])
        selection["target_start_byte"] += 1
        assert review(root, **selection)["status"] == "unknown"
```

JavaScript produces `POST /items` and an edge from `api.js` line 4
through local name `read` to `util.js` line 1. TypeScript produces
`POST /v1/items` and an edge from `api.ts` line 5 to `util.ts` line 1.
The ordered `path` contains the registered handler and exported function.
The `calls` array points at the call expression. The import and registration
locations appear separately in `import_site` and `routes`. Mounting the
router adds no call edge.

## Review one named local helper in Python

Pass `helper="prepare"` to require exactly the two direct calls from
`submit` to `prepare` and from `prepare` to the imported export. The helper
must be a unique, stable top-level function declaration in the handler file.
Both calls share the 4,096-site budget. Without a helper selection, the API, routes CLI and CI
review only a direct call from the handler to the import.

Run this after the Python example above using its `js` bytes and imports.

```python
caller = js.replace(b"read(req)", b"prepare(req)") + b"function prepare(req) { read(req); }\n"
sibling = b"export function parse(req) {}\n"
with TemporaryDirectory() as work:
    root = Path(work)
    (root / "api.js").write_bytes(caller)
    (root / "util.js").write_bytes(sibling)
    selection = dict(source="api.js", app="app", handler="submit",
                     target_source="util.js", target="parse", target_start_byte=7,
                     source_sha256=sha256(caller).hexdigest(),
                     target_sha256=sha256(sibling).hexdigest())
    assert review(root, **selection)["status"] == "unknown"
    report = review(root, **selection, helper="prepare")
    assert report["status"] == "path_found"
    assert [step["name"] for step in report["path"]] == ["submit", "prepare", "parse"]
    assert [call["local"] for call in report["calls"]] == ["prepare", "read"]
```

The two call sites retain their local names and point to the respective
definition files. A direct call that skips the selected helper cannot
satisfy this request. A shadowed binding, ambiguous helper, callback-only
path or exhausted budget yields `unknown` without a partial witness.

### Select the helper from the routes CLI

Save the exact `caller` and `sibling` bytes from the helper example above
as `api.js` and `util.js`. The extra function changes the caller hash.

```bash
depreach routes . --framework express --source api.js --app app \
  --handler submit --via prepare --target parse --target-source util.js \
  --source-sha256 6163d0dc2eeabaf9039ea670e10ee401d5ba825f8f35df664f1b2372b2df14f7 \
  --target-sha256 09339abe5ac82c97bec32ec576dd8928d14a2a95c7bceeb62d446b125ba35fbe \
  --target-start-byte 7
```

The first call on line 4 leads to `prepare` on line 6. The second call
on line 6 uses `read` to reach `parse` on line 1 of the sibling. Append
`--json` for the same ordered evidence as the Python API. Omitting `--via`
on this fixture returns `unknown` (exit 3). The option accepts one name
once and requires the complete pinned Express sibling selection. It is
unavailable for same-file paths or FastAPI. CI uses `--route-via` instead.

## Scope and uncertainty

- Use two distinct canonical project-relative sibling paths with the same
  explicit extension (`.js`, `.mjs`, `.ts` or `.mts`). Use simple ASCII
  filenames and forward slashes. Declaration files, links and UTF-8 byte
  order marks are unsupported. Each file is limited to 256 KiB, 20,000
  syntax nodes and depth 128. Lines start at 1. Byte offsets and byte
  columns start at 0. The export offset points to the declaration after
  `export `, including `async` if present.
- Use the [supported Express registrations](EXPRESS.md), one named value
  import from the literal sibling path and one direct named function
  export. The handler module may also import Express. The sibling must
  have no imports or other exports. The review examines at most 4,096
  call sites across the selected bodies. It skips nested functions and classes.
- The API returns `unknown` with reasons for mismatched evidence, incomplete
  route discovery, ambiguous bindings or no supported direct call. For
  example, changing the JS handler to `function submit(read) { read(); }`
  shadows the import. The call stays unresolved even with updated hashes.
  Type-only imports, indirect calls and chains through multiple helpers are
  outside this review.
- A static witness leaves `runtime_proven` false. It does not establish
  runtime module resolution, HTTP exposure, vulnerability reachability
  or exploitability. No scanner finding or policy decision changes.
