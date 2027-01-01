# Review a direct Express call across two files

Use `scripts.express_imports.review` from trusted Python code with the
DepReach `node` extra installed. This opt-in API has no CLI or CI integration.
It reads two explicit files without running application code, loading npm
packages or searching directories. Keep the report local if route names or
source locations are private.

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
  call sites in the handler body. It skips nested functions and classes.
- The API returns `unknown` with reasons for mismatched evidence, incomplete
  route discovery, ambiguous bindings or no supported direct call. For
  example, changing the JS handler to `function submit(read) { read(); }`
  shadows the import. The call stays unresolved even with updated hashes.
  Type-only imports, indirect calls and chains through local helpers are
  outside this review.
- A static witness leaves `runtime_proven` false. It does not establish
  runtime module resolution, HTTP exposure, vulnerability reachability
  or exploitability. No scanner finding or policy decision changes.
