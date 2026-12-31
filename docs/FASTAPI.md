# Review FastAPI entry points offline

Run discovery from a trusted environment with DepReach installed. Select a
project root, one relative Python file and one top-level application binding.
There is no automatic project scan, dependency installation or FastAPI import.
This optional command leaves normal scans and graph roots unchanged.

For example, save this file as `project/src/api.py`.

```python
from fastapi import FastAPI, APIRouter
from lib import parse
app = FastAPI()
router = APIRouter(prefix="/items")

@app.get("/status")
def status(): return "ok"

@router.post("/{key}")
async def submit(key: str): parse(key)

app.include_router(router, prefix="/v1")
```

```bash
python -I -m scripts.fastapi_entries project --source src/api.py --app app
```

In a trusted DepReach checkout with its virtual environment active, use
`python -B -m scripts.fastapi_entries project --source src/api.py --app app`.
Keep the checkout and working directory separate from scanned code.

The single JSON document includes these `entries`, ordered by verb and route.
The line is the one-based function definition line. Treat names and paths as
untrusted data, including any sensitive values within route strings.

```json
[
  {"function": "api.status", "line": 7, "route": "/status", "verb": "GET"},
  {"function": "api.submit", "line": 10, "route": "/v1/items/{key}", "verb": "POST"}
]
```

| Status | Exit | Interpretation |
| --- | --- | --- |
| `candidates` | 0 | At least one static candidate within the supported subset |
| `partial` | 0 | Candidates plus skipped or ambiguous evidence. Review `reasons` |
| `unknown` | 3 | No supported selection, invalid source or a limit reached |

Invalid CLI arguments exit 2. Every report has `limitations`. An empty result
does not establish the absence of routes. Never use these exit codes as a
vulnerability policy gate.

## Check a reviewed function in the explicit graph

For this example, put `def parse(value): pass` in `dependency/lib.py` outside
the project. With the same reviewed, unchanged files, run the following in a
trusted Python session. Only use source directories you have prepared for
graph analysis. Building the graph reads the whole source trees and has a
different scope from discovery.

```python
from pathlib import Path
from scripts.fastapi_entries import discover
from scripts.python_graph import build_python_graph, select_entrypoints

root = Path("project").resolve()
report = discover(root, "src/api.py", "app")
graph = build_python_graph(root, dependency_sources=[Path("dependency")])

def select_reviewed(name):
    entry, = [e for e in report["entries"] if e["function"] == name]
    scoped, info = select_entrypoints(graph, [name])
    if info["resolved"] != [name] or info["reasons"]:
        raise ValueError("Check the entry point and module layout")
    symbol = graph.symbols[name]
    if Path(symbol["file"]) != root / "src/api.py" or symbol["line"] != entry["line"]:
        raise ValueError("Review the source identity again")
    return scoped

submit = select_reviewed("api.submit")
assert submit.path(["lib.parse"], include_speculative=False) == ["api.submit", "lib.parse"]
status = select_reviewed("api.status")
assert not status.path(["lib.parse"], include_speculative=False)
```

This shows a possible static call from one selected body. Review graph gaps
before interpreting missing paths. Discovery does not prove runtime dispatch,
network exposure or exploitability. The separate [reviewed Python CI
workflow](PYTHON_REACHABILITY.md) has stricter requirements for decorated
functions. Do not pipe discovered names directly to that workflow.

## Supported evidence and limits

- Direct module-level imports of `FastAPI` and `APIRouter` from `fastapi`,
  including aliases and qualified constructors. Use simple, unique bindings.
  Graph module naming strips a leading `src/` or `lib/` and handles packages.
  Discovery cannot detect collisions across other files or verify imports.
- Top-level synchronous and asynchronous handlers with literal slash-prefixed
  paths on `get`, `put`, `post`, `patch`, `delete`, `head`, `options` and `trace`.
  `api_route` requires an explicit literal list or tuple of supported methods.
  Local routers require a later direct `app.include_router(router)`. Literal
  include and router prefixes are prepended in that order.
- A shared verb and exact route is ambiguous. Rebindings, wildcard imports,
  wrappers, dynamic route expressions and unsupported registration styles
  can cause omissions. The syntax pass cannot resolve factories, arbitrary
  side effects, nested routers, route precedence or dependency injection.
  Other decorator options are not evaluated.
- One regular unlinked UTF-8 Python file up to 256 KiB, 20,000 AST nodes and
  512 expanded registrations. Each route literal or prefix is limited to 512
  characters. Oversized files or excess registrations yield no candidates.
