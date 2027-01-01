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

## Supported subset

- Select one application using `--app`. Use a direct default import from
  `express` or a direct unshadowed `require("express")` bound with `const`.
  Initialize the app in a top-level `const` with a zero-argument call.
  The inline form `const app = require("express")()` is supported too.
- Use standalone top-level calls to `get`, `post`, `put`, `patch`, `delete`,
  `head`, `options` or `trace` after initialization. Supply a quoted,
  unescaped, slash-prefixed path of at most 512 printable characters and
  one top-level named function declaration, including async functions.
  Duplicate literal method and path pairs are withheld.
- Dynamic paths, inline callbacks, middleware chains, imported callbacks,
  routers, wrappers and conditional registrations are outside this subset.
  Rebindings, unsupported references to the application, TypeScript-specific
  value declarations and ambiguous scopes can suppress candidates. Discovery
  cannot establish module resolution, actual registration order, HTTP
  exposure, handler execution, reachability or exploitability.
- Use a project-relative path with forward slashes outside `node_modules`.
  One regular unlinked UTF-8 JS or TS file is read, up to 256 KiB. Supported
  extensions are `.js`, `.cjs`, `.mjs`, `.ts`, `.cts` and `.mts`, excluding
  declaration files. Limits are 20,000 syntax nodes, depth 128, 128 characters
  per application or handler name and 512 candidate registrations.
