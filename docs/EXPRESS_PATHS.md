# Review a same-file Express handler path

Use `scripts.express_paths.trace_path` after reviewing a handler registration.
It consumes an existing `JavaScriptBindings` capture and performs no file
reads, imports of application code or target execution. It does not discover
routes, infer HTTP exposure or change scanner policy.

## Offline example

Run this Python example in a trusted DepReach checkout with the `node` extra
installed. The synthetic source remains in memory. The example selects a
known top-level declaration from the same capture that supplies the bindings.

```python
from scripts.express_paths import trace_path
from scripts.javascript_bindings import JavaScriptBindings
from scripts.javascript_syntax import parse_javascript

raw = b"""const express = require('express');
const app = express();
function submit() { validate(); }
function validate() { parse(); }
function parse() {}
app.post('/submit', submit);
"""
bindings = JavaScriptBindings(parse_javascript("api.js", raw))
handler, = [row for row in bindings.facts["functions"]
            if row["qualified_name"] == "submit" and row["kind"] == "function_declaration"]
result = trace_path(bindings, handler="submit", definition_start_byte=handler["start_byte"],
                    target="parse", max_depth=2, max_calls=2)
assert result["status"] == "path_found"
assert [step["name"] for step in result["path"]] == ["submit", "validate", "parse"]
assert [site["line"] for site in result["calls"]] == [3, 4]
```

Pass the exact zero-based byte offset of the function declaration, including
`async` when present and excluding an outer `export`. A name or line alone
cannot identify the selected declaration. Keep the same unmodified capture
for registration and path review. Match both positions to the reviewed
source before using the evidence.

## Evidence and bounds

- `path_found` supplies ordered function definitions in `path` and the
  intervening call sites in `calls`. Each includes a one-based `line`,
  zero-based UTF-8 byte `column` and absolute byte offset `start_byte`.
  Calls include `caller` and `callee`. A witness is syntactic. Conditions,
  execution order and runtime impact remain unverified.
- `unknown` supplies empty lists and explicit `reasons`. For example,
  `no_direct_path_observed` can occur when a function is only passed as a
  callback. It gives no negative reachability verdict. Both outcomes set
  `runtime_proven` to false.
- The API accepts distinct named top-level JS or TypeScript function
  declarations. It starts in the handler body and follows direct calls to
  stable module bindings. It skips nested functions, classes and parameter
  initializers. It does not follow imports, aliases, property calls, optional
  calls, callbacks or shadowed names. Dynamic scopes, unsupported writes
  and some TypeScript declarations can prevent review.
- Breadth-first search visits each resolved function at most once.
  `max_depth` counts call edges and `max_calls` counts examined call sites,
  including unresolved and repeated calls. Defaults and maxima are 24 and
  4,096 respectively. Both must be positive integers. Reaching a bound
  without a witness can yield `depth_limit` or `call_limit`. The review
  accepts up to 256 KiB and 20,000 syntax nodes, with a 128-step lexical
  scope lookup limit and 128 characters per selected name.
