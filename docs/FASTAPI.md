# Review FastAPI entry points offline

Run discovery from a trusted environment with DepReach installed. Select a
project root, one relative Python file and one top-level application binding.
Discovery reads only that file. It does not import FastAPI or install dependencies.
Optional path and dependency reviews read local Python sources. All modes leave normal
scans and graph roots unchanged.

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

## Use the DepReach CLI

With a DepReach installation that includes `routes`, run these commands
from a trusted directory outside the example project. Use the API file
above and save `def parse(value): pass` in `project/src/lib.py`.

```bash
depreach routes project --source src/api.py --app app
depreach routes project --source src/api.py --app app --target lib.parse
depreach routes project --source src/api.py --app app --target lib.parse --json
```

Discovery reads the selected file. Adding one local `--target` reviews
all discovered handlers against the same graph snapshot. For this example,
the terminal shows the following results.

```text
GET /status | api.status (line 7)
  no_path_found
POST /v1/items/{key} | api.submit (line 10)
  path_found | api.submit -> lib.parse
```

Text output escapes control and non-ASCII characters. Add `--json` in either
mode for the full discovery report, including limitations, original route
values and, when requested, `handler_reviews`. Review top-level `reasons`
for discovery gaps and each handler's `reasons` for path-specific gaps.
These modes skip injection review. Add `--depends` alongside `--target`
for the [overview of all handlers and immediate providers](FASTAPI_OVERVIEW.md).
For one handler, use [explicit provider selection](#trace-a-selected-provider-to-a-local-function).
Scan policy stays unchanged.
It cannot establish runtime dispatch, exposure or exploitability.

Exit 0 requires complete discovery and, if requested, conclusive reviews
without gaps. Invalid arguments exit 2. Missing files, partial discovery,
no candidates and incomplete reviews exit 3. Available evidence is retained.
The lower-level discovery command above keeps its original exit behavior.

## Include route candidates in a CI summary

Use the `project/src/api.py` example above with a supported dependency
input in `project`. For an offline smoke test, put `demo==1.2.0` in
`project/requirements.txt` and `[]` in a separate `advisories.json`.
This empty fixture provides no real advisory coverage. Use a new output
directory for each run.

```bash
depreach ci project --offline --advisories advisories.json --routes fastapi src/api.py app -o fastapi-report
```

Supply `--routes FRAMEWORK SOURCE APP` once. The source is relative to
the current scan root. With `--scan-directory`, use a path relative to
the selected service. Discovery reads the file again on each run without
executing it or selecting graph roots. Omit the option to skip discovery.

Inspect `route_discovery` in `fastapi-report/summary.json`. Check
`status`, `entries` and `reasons` for partial or unknown results.
These local candidates do not change findings, policy or the scan exit
code. DepReach does not send them to providers. Restrict artifact access
because the summary can contain private routes, file paths and names.

### Review a local target in CI

Use `project/src/api.py` and add `def parse(value): pass` to
`project/src/lib.py`. Select a qualified local function. The handlers
share one bounded graph capture. The example finds `api.submit` calling
`lib.parse` and reports `no_path_found` for `api.status`.
Keep the same offline dependency and advisory fixtures.

```bash
depreach ci project --offline --advisories advisories.json --routes fastapi src/api.py app --route-target lib.parse -o fastapi-paths
```

Supply `--route-target` once with `--routes`. In `summary.json`,
`route_discovery.entries` keeps the registrations. Inspect each
`handler_reviews` row for its own status, path and reasons. A partial
discovery retains supported handlers. A missing target leaves their
reviews unsupported even when discovery reports `candidates`.

Paths are local static evidence. They do not prove execution or
exploitability, select vulnerability scan roots, or affect CI policy.
Keep handler names and target details private with the route summary.

## Review one path across local files

For the CLI example, add `project/src/lib.py` with the following content.

```python
def parse(value): pass
```

Select a discovered handler by its exact qualified name and a distinct local
function. Supply each flag once. Missing or repeated flags exit 2 when
requesting a review. For a trusted installation, run both commands below.

```bash
python -I -m scripts.fastapi_entries project --source src/api.py --app app --handler api.submit --target lib.parse
python -I -m scripts.fastapi_entries project --source src/api.py --app app --handler api.status --target lib.parse
```

The discovery report retains its own status. With these flags, read the
additional `path_review` object for the result. For the first command it contains the following fields.

```json
{
  "handler": "api.submit",
  "target": "lib.parse",
  "status": "path_found",
  "path": ["api.submit", "lib.parse"],
  "reasons": [],
  "runtime_proven": false
}
```

The second command selects only `api.status` and returns `no_path_found` with
an empty path. The review exit code reflects the evidence available.

| Review status | Exit | Interpretation |
| --- | --- | --- |
| `path_found` | 0 | A static path exists without speculative edges. Check any other gaps in `reasons`. |
| `no_path_found` | 0 | No path found in this scoped graph and no reported gap affecting the target. |
| `unknown` | 3 | Inconclusive evidence, such as a speculative path alone, ambiguous module, changed file or incomplete input. |
| `unsupported` | 3 | Invalid selection, undiscovered handler or missing or unsupported local function. |

The review binds the handler to its captured source text, file and definition
line. It uses a bounded first-party snapshot under the project root (up to
1,024 Python files, 2 MiB per file, 16 MiB total). Hidden paths and excluded
directories such as tests are omitted. Use a stable checkout. Capture is not
atomic. Imported third-party packages are outside this review. A static path
does not demonstrate runtime execution. No CI policy is applied.

## Review all discovered handlers against one target

With the same `project/src/api.py` and `project/src/lib.py` as above, run

```bash
python -I -m scripts.fastapi_entries project --source src/api.py --app app --all-handlers --target lib.parse
```

The report keeps the original discovery fields and adds `handler_reviews`,
sorted by qualified handler name. Each row has the single-handler review
fields plus `routes`. Each route records its HTTP `verb`, expanded `route`
and handler definition `line`. Multiple registrations share one review.

| Handler | Route | Status | Path |
| --- | --- | --- | --- |
| `api.status` | `GET /status` | `no_path_found` | `[]` |
| `api.submit` | `POST /v1/items/{key}` | `path_found` | `["api.submit", "lib.parse"]` |

The command builds at most one graph from a single bounded snapshot.
Each handler must match the captured file and definition line. Each
selection starts at that handler alone and never follows dependency
injection. Up to 512 registrations are reviewed, with at most 128 names
per reported path. A path describes static calls only.

Exit 0 requires complete discovery and a conclusive result without gaps
for every handler. Exit 3 preserves available results alongside discovery
gaps or individual review reasons. For example, a conflicting registration
is omitted with `ambiguous_route` in the top-level `reasons`. A speculative
path alone yields `unknown`, while a missing local target normally yields
`unsupported`. No candidates produce an empty list and exit 3.
Use exactly one `--target` with `--all-handlers`. Add `--depends` for the
[overview of handlers and immediate providers](FASTAPI_OVERVIEW.md).
Individual `--handler` or `--provider` selectors conflict with this mode.
Conflicting flags or a target alone exit 2.

## Review one handler's immediate Depends providers

Save this independent example as `project/src/accounts.py`.

~~~python
from fastapi import Depends, FastAPI
from typing import Annotated
app = FastAPI()

def token(): pass
async def user(key=Depends(token)): pass
def audit(): pass

@app.get("/me", dependencies=[Depends(audit)])
async def profile(account: Annotated[str, Depends(user)]): pass
~~~

~~~sh
python -I -m scripts.fastapi_entries project --source src/accounts.py --app app --handler accounts.profile --depends
~~~

Use `--depends` with exactly one discovered handler. This adds an `injection_review` object to the discovery report.
The command uses the same bounded source snapshot as path review to match
the handler and providers by qualified name, file and definition line.

~~~json
{
  "handler": "accounts.profile",
  "status": "providers_found",
  "providers": [
    {"function": "accounts.user", "line": 6, "depends_line": 10, "origin": "annotation", "parameter": "account"},
    {"function": "accounts.audit", "line": 7, "depends_line": 9, "origin": "decorator", "parameter": null}
  ],
  "reasons": [],
  "runtime_proven": false
}
~~~

The review stops after one hop. Only `accounts.user` requests `accounts.token`,
so the latter is omitted. These declarations add no direct calls or graph roots.
The review cannot establish runtime injection or account for overrides.

- Use a direct `from fastapi import Depends` or `import fastapi`, including
  aliases. Use an earlier undecorated module-level function in the same
  file or [import a provider from a sibling module](FASTAPI_OVERVIEW.md#review-a-provider-from-a-sibling-module).
  Both synchronous and asynchronous functions are supported. For imported
  providers, `line` refers to the definition in the sibling file and
  `depends_line` refers to the declaration in the selected file.
- A possible write to `fastapi.Depends`, `typing.Annotated` or
  `typing_extensions.Annotated` in the selected file makes that attribute
  uncertain across imports. Look for `modified_depends` or `modified_annotated`.
  This conservative check follows module imports and simple name assignments,
  including writes in branches or later scopes. It cannot track arbitrary
  runtime changes or writes from other files.
- Supported sites are parameter defaults, `Annotated` metadata from `typing`
  or `typing_extensions`, and literal lists or tuples in one route decorator's
  `dependencies` option. Use a simple name as the positional provider or
  `dependency=` argument. An optional `use_cache` must be a literal boolean.
- Stacked route decorators can represent different registrations. Their
  decorator dependencies are withheld with `ambiguous_registration`.
  Unambiguous parameter evidence is retained. Application and router
  dependencies, string annotations and indirect aliases are outside scope.
- `providers_found` and `none_found` exit 0. The latter means no supported
  declarations were found. Dynamic arguments, shadowing, identity mismatches
  or more than 128 declarations produce `unknown` or `partial` with reasons
  and exit 3. An unsupported selection also exits 3.

## Trace a selected provider to a local function

For a separate example, save this as `project/src/api.py` and put
`def parse(): pass` in `project/src/helper.py`.

~~~python
from fastapi import Depends, FastAPI
from helper import parse
app = FastAPI()

async def validate(): parse()
def audit(): pass

@app.post("/submit", dependencies=[Depends(audit)])
def submit(key=Depends(validate)): pass
~~~

List the immediate registrations first. After reviewing them, name one
provider explicitly and supply a distinct local target.

~~~sh
python -I -m scripts.fastapi_entries project --source src/api.py --app app --handler api.submit --depends
python -I -m scripts.fastapi_entries project --source src/api.py --app app --handler api.submit --depends --provider api.validate --target helper.parse
~~~

With the installed CLI, run these commands against the same files.

~~~sh
depreach routes project --source src/api.py --app app --handler api.submit --depends
depreach routes project --source src/api.py --app app --handler api.submit --depends --provider api.validate --target helper.parse
~~~

The second command includes the following evidence.

~~~text
Immediate Depends | api.submit | providers_found
  api.validate (line 5) | parameter key | Depends line 9
  api.audit (line 6) | decorator | Depends line 8
Static provider path | api.validate | target helper.parse
  path_found | api.validate -> helper.parse
~~~

The first line number on each registration identifies the provider
definition. The second locates the `Depends` declaration. Registration
does not imply a call from `api.submit`. Only the selected provider starts
the static path. No nested registrations are followed.

Add `--json` to either command for the full `injection_review` and, when
requested, `provider_path_review`. A dynamic registration can leave a
known path visible while the command exits 3. Selecting an unrelated
provider also exits 3. For a single handler, use `--handler` and `--depends` together. In this
mode `--provider` and `--target` must appear together or both be omitted.
Conflicting or repeated selectors exit 2.

Both interfaces check the handler and provider identities again using
one graph snapshot. Read the registration in `injection_review` and the
static path in `provider_path_review`. Only the provider starts this path.

~~~json
{
  "provider": "api.validate",
  "target": "helper.parse",
  "status": "path_found",
  "path": ["api.validate", "helper.parse"],
  "reasons": [],
  "runtime_proven": false
}
~~~

Selecting `api.audit` instead gives `no_path_found` in this example.
Both outcomes exit 0 with a complete provider review. Partial registration
evidence keeps exit 3 even when the selected provider has a known path.
An unrelated or nested-only provider, ambiguous identity or speculative
path alone yields an empty path and exit 3. Missing or repeated selection
flags exit 2. The review never picks a provider automatically or follows
nested injections. Registration does not establish a direct handler call,
runtime impact or a policy verdict.

## Check a reviewed function in the explicit graph

For this separate example, start with only the original API file in the project.
Put `def parse(value): pass` in `dependency/lib.py` outside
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
  side effects, nested routers, route precedence or runtime injection.
  Other decorator options are not evaluated.
- One regular unlinked UTF-8 Python file up to 256 KiB, 20,000 AST nodes and
  512 expanded registrations. Each route literal or prefix is limited to 512
  characters. Oversized files or excess registrations yield no candidates.

## Reproduce the offline corpus

From a trusted DepReach checkout with the virtual environment active, run

```bash
python -B -m scripts.evaluate_fastapi
```

The version 1 [corpus](../tests/fastapi_corpus/cases.json) contains six
synthetic cases. Each gets a fresh temporary directory containing only
`api.py` and `helper.py`. The evaluator calls discovery without importing
either file. To compare a modified copy, pass `--cases path/to/cases.json`.
Keep the expected evidence independent of the scanner output.

The JSON report compares discovery entries, statuses, reasons, registration
sites and path reviews exactly. It excludes general limitations text.
A provider path starts at the selected provider. The handler appears in
the separate registration evidence. Inserting the handler at the front
of the expected provider path causes a mismatch even if the status agrees.

The denominator includes every case. Each case contributes to one count.

| Count | v1 | Meaning |
| --- | ---: | --- |
| `correct_decisions` | 3 | Exact direct, no-call and cross-file provider results |
| `incorrect_conclusions` | 0 | Evidence mismatch other than an abstention |
| `abstentions` | 0 | Expected a decision and received unknown or unsupported |
| `expected_uncertainty` | 3 | Exact refusals for unrelated, ambiguous and dynamic providers |
| `skips` | 0 | A fixture I/O failure prevented evaluation |

Exit 0 requires every case to match. Mismatches, abstentions and skips
exit 1. Invalid arguments or an unreadable corpus exit 2. This small
regression set measures static evidence only. It cannot establish runtime
impact or estimate accuracy on production applications.
