# Discover Express route registrations offline

Run this opt-in module from a trusted DepReach checkout with the `node`
extra installed in its Python environment. It uses the project Tree-sitter
grammars and lexical binding analysis. It never imports or runs the selected
file, installs packages or starts a server. It does not change scans, graph
roots or policy.

## JavaScript and TypeScript examples

Save this CommonJS file as `project/server.js`.

```js
const express = require("express");
const app = express();
function list(req, res) { res.end(); }
app.get("/items", list);
```

Save this TypeScript file as `project/api.ts`.

```ts
import makeApp from "express";
const api = makeApp();
export async function submit(req: Request, res: Response) {}
api.post("/items/:id", submit);
```

Run each command outside the example project.

```bash
python -B -m scripts.express_entries project --source server.js --app app
python -B -m scripts.express_entries project --source api.ts --app api
```

Each command prints one JSON document. The TypeScript example produces
this row in `entries`. Both line numbers are one-based in the selected file.

```json
{
  "verb": "POST",
  "route": "/items/:id",
  "handler": "submit",
  "registration_line": 4,
  "definition_line": 3
}
```

The JavaScript example reports `GET /items` with handler `list`. Append
`app.post(path, list);` to that file and repeat the first command. The
original row remains, with status `partial` and reason `unsupported_route`.

| Status | Exit | Meaning |
| --- | ---: | --- |
| `candidates` | 0 | Supported registration syntax found without reported gaps |
| `partial` | 3 | Review retained rows alongside the gaps in `reasons` |
| `unknown` | 3 | No supported selection, incomplete input, parser unavailable or a limit reached |

Invalid CLI arguments exit 2. Treat route strings and names as untrusted.
Every report includes `limitations` and `runtime_proven: false`.

## Use the installed CLI

With a DepReach version that supports Express and the optional `node`
extra installed, run these commands against the files above.

```bash
depreach routes project --framework express --source server.js --app app
depreach routes project --framework express --source api.ts --app api --json
```

The default terminal summary shows the verb, route, registration line,
handler and definition line. Add `--json` for the same evidence as the
module commands. Without `--framework express`, the CLI selects FastAPI.
It never infers the framework from the extension. A missing or incompatible
optional parser yields `parser_unavailable` and exit 3.

## Include route candidates in a CI summary

Use the `project/server.js` example above with a supported dependency
input in `project`. For an offline smoke test, put `demo==1.2.0` in
`project/requirements.txt` and `[]` in a separate `advisories.json`.
This empty fixture provides no real advisory coverage. Use a new output
directory for each run.

```bash
depreach ci project --offline --advisories advisories.json --routes express server.js app -o express-report
```

Supply `--routes FRAMEWORK SOURCE APP` once. The source is relative to
the current scan root. With `--scan-directory`, use a path relative to
the selected service. Discovery reads the file again on each run without
executing it or selecting graph roots. Omit the option to skip discovery.

Inspect `route_discovery` in `express-report/summary.json`. Check
`status`, `entries` and `reasons` for partial or unknown results.
Missing optional parsers produce an explicit `parser_unavailable` gap.
These local candidates do not change findings, policy or the scan exit
code. DepReach does not send them to providers. Restrict artifact access
because the summary can contain private routes, file paths and names.

### Review a local target in CI

Use `project/routes.js` from the single-handler example below. Select a
named function in that file. The two registrations share one review of
`submit` with the path `submit` to `validate` to `parse`. The `calls`
array includes source positions. All handlers share one parse and call
budget.
Keep the same offline dependency and advisory fixtures.

```bash
depreach ci project --offline --advisories advisories.json --routes express routes.js app --route-target parse -o express-paths
```

Supply `--route-target` once with `--routes`. In `summary.json`,
`route_discovery.entries` keeps the registrations. Inspect each
`handler_reviews` row for its own status, path and reasons. A partial
discovery retains supported handlers. A missing target leaves their
reviews unknown even when discovery reports `candidates`.

Paths are local static evidence. They do not prove execution or
exploitability, select vulnerability scan roots, or affect CI policy.
Keep handler names and target details private with the route summary.

## Trace a registered handler to a local target

Save this independent example as `project/routes.js`.

```js
const express = require("express");
const app = express();
function submit() { validate(); }
function validate() { parse(); }
function parse() {}
app.post("/items", submit);
app.put("/items", submit);
```

```bash
python -B -m scripts.express_entries project --source routes.js --app app --handler submit --target parse
```

The installed CLI can review the same file with one capture.

```bash
depreach routes project --framework express --source routes.js --app app --handler submit --target parse
```

The summary includes `submit -> validate` at line 3 and `validate -> parse`
at line 4. Byte columns start at zero. Text output escapes control and
non-ASCII characters. Add `--json` for the ordered definitions and call
sites. The FastAPI options `--depends` and `--provider` are invalid here.

Supply both selectors once, using distinct names. With neither selector,
the discovery report is unchanged. For the equivalent Python API, call
`discover("project", "routes.js", "app", handler="submit", target="parse")`
from `scripts.express_entries`.

The report keeps its discovery status and adds `path_review`. In this
example `routes` contains both `POST /items` and `PUT /items`. They share
one definition of `submit` and one static path, `submit -> validate -> parse`.
The ordered `path` lists function identities. The `calls` list points to
the calls on lines 3 and 4. Both use one-based lines and zero-based UTF-8
byte columns and offsets in the parsed source, after removal of any UTF-8
BOM. The same parse and lexical bindings supply all of this evidence.

Exit 0 requires complete discovery and a `path_found` review. Exit 3 keeps
a witness if discovery is partial. An unregistered handler, an unstable
binding or an inconclusive search yields `unknown`, empty path evidence
and explicit reasons. Check both the top-level and review reasons.
A handler without a target or repeated selectors exit 2.

The [same-file path API](EXPRESS_PATHS.md) follows direct calls between
named function declarations in JS or TS. It skips callbacks and dynamic
targets. Absence of a witness leaves reachability unresolved. A witness
does not establish runtime execution or change policy.

## Review every registered handler against one target

With the installed CLI, omit `--handler` to review all discovered handlers
in the selected JS or TS file. Use the same `project/routes.js` as above.

```bash
depreach routes project --framework express --source routes.js --app app --target parse --json
```

The Python equivalent is `discover("project", "routes.js", "app", target="parse")`
from `scripts.express_entries`. The lower-level module CLI still requires
both selectors for a single-handler review.

The discovery fields stay intact. Each row of `handler_reviews` groups the
handler's `routes` and includes its own path, call sites, status and reasons.
The example returns one `path_found` row for both verbs. Append these lines
and run the same command again.

```js
function status() {}
app.get("/status", status);
```

The original path remains available. The new row reports `unknown` with
`no_direct_path_observed`, and the CLI exits 3. Remove `--json` to read
the routes and call locations grouped by handler in the terminal.

The overview uses one parse and checks handlers in first registration order.
It caches call sites per function and shares a budget of 4,096 examined
calls across all handlers. Each visit to a shared helper's calls consumes
budget. A search that needs more calls returns `overview_call_limit`.
The 24-edge depth bound applies to each search. Exit 0 requires complete
discovery and a path for every handler. Partial discovery, no candidates
or any inconclusive review exits 3.

## Same-file routers

Save this example as `project/router.js`.

```js
const express = require("express");
const app = express();
const router = express.Router();
function submit() { parse(); }
function parse() {}
router.post("/items", submit);
app.use("/v1", router);
```

```bash
depreach routes project --framework express --source router.js --app app --target parse --json
```

The candidate is `POST /v1/items`. The JSON keeps the router declaration
(line 3), handler definition (line 4), registration of `/items` (line 6)
and mount at `/v1` (line 7). The call path starts at `submit` and follows
the call to `parse` on line 4. Mounting the router adds no call edge.

Use a top-level `const` with `express.Router()`, `require("express").Router()`
or a named ES import such as `import { Router as makeRouter } from "express"`
followed by `const router = makeRouter()`. Initialize the router before
registration and mounting. Either operation can come first after that.
Use one level of standalone `app.use(prefix, router)` calls with a quoted,
unescaped, slash-prefixed literal of up to 512 printable characters.
Dynamic prefixes, pattern syntax and repeated slashes are unsupported.
A trailing slash is removed when joining the prefix to the router path.

Each mount expands each router registration once. All expanded and direct
candidates share the 512-registration limit and duplicate check. An
unmounted router contributes no routes. Ambiguous writes or aliases can
suppress mounted candidates while independent app routes remain visible.

## Named arrow handlers

Save this TypeScript example as `project/arrow.ts`.

```ts
import express from "express";
const app = express();
const router = express.Router();
const submit = async (req: Request) => parse(req);
function parse(req: Request) {}
router.post("/items", submit);
app.use("/v1", router);
```

```bash
depreach routes project --framework express --source arrow.ts --app app --target parse --json
```

The review for `POST /v1/items` starts at the arrow expression on line 4.
The call on that line leads to the declaration of `parse` on line 5.
The registration and mount appear separately on lines 6 and 7.

Use a top-level `const` initialized with an arrow before registering its
name on the app or router. Both expression and block bodies work in JS
and TS. Helpers and targets must still be named function declarations.
A call only inside a nested callback or through a shadowed name leaves
the path unknown. Inline route callbacks remain unsupported.

## Supported subset

- Select one application using `--app`. Use a direct default import from
  `express` or a direct unshadowed `require("express")` bound with `const`.
  Initialize the app in a top-level `const` with a zero-argument call.
  The inline form `const app = require("express")()` is supported too.
- Use standalone top-level calls to `get`, `post`, `put`, `patch`, `delete`,
  `head`, `options` or `trace` after initialization. Supply a quoted,
  unescaped, slash-prefixed path of at most 512 printable characters and
  one named top-level handler (a function declaration or a const-bound arrow,
  including async forms).
  Duplicate literal method and path pairs are withheld.
- Dynamic paths, inline callbacks, middleware chains, imported callbacks,
  nested routers, wrappers and conditional registrations are outside this subset.
  Rebindings, unsupported references to the application, TypeScript-specific
  value declarations and ambiguous scopes can suppress candidates. Discovery
  cannot establish module resolution, actual registration order, HTTP
  exposure, handler execution, reachability or exploitability.
- Use a project-relative path with forward slashes outside `node_modules`.
  One regular unlinked UTF-8 JS or TS file is read, up to 256 KiB. Supported
  extensions are `.js`, `.cjs`, `.mjs`, `.ts`, `.cts` and `.mts`, excluding
  declaration files. Limits are 20,000 syntax nodes, depth 128, 128 characters
  per application, router or handler name and 512 candidate registrations.
