# Review FastAPI handlers and immediate providers together

Use this offline review to find static paths to one local Python function.
The review reads source files without importing the application. It does
not verify runtime injection, network exposure or exploitability, and it
leaves normal scan policy and graph roots unchanged.

## Run a two-file example

From a trusted DepReach checkout with the virtual environment active,
prepare a separate directory called `project`. Save this as `project/api.py`.

```python
from fastapi import Depends, FastAPI
from helper import parse
app = FastAPI()

def validate(): parse()
def unrelated(): parse()

@app.get("/items")
@app.post("/items")
def items(key=Depends(validate)): pass

@app.get("/profile", dependencies=[Depends(validate)])
def profile(): parse()
```

Save this as `project/helper.py`.

```python
def parse(): pass
```

With a DepReach installation that includes the overview, run

```bash
depreach routes project --source api.py --app app --depends --target helper.parse
```

The terminal groups each handler's routes, static result and immediate
registrations. Both handlers register `api.validate`. Its path to
`helper.parse` appears once in a separate provider section. Add `--json`
for the full evidence described below. Omit `--depends` for handler paths
alone. A target is required when using `--depends` without a handler.

For the equivalent JSON review from the trusted checkout, run

```bash
python -B -m scripts.fastapi_entries project --source api.py --app app --all-handlers --depends --target helper.parse
```

The equivalent Python call returns the same JSON-compatible dictionary.

```python
from pathlib import Path
from scripts.fastapi_entries import discover

report = discover(Path("project"), "api.py", "app", all_handlers=True,
                  depends=True, target="helper.parse")
```

## Read the evidence

The top-level discovery status, entries and reasons retain their original
meaning. Review the three lists separately.

| List | Result for this example |
| --- | --- |
| `handler_reviews` | Both verbs on `/items` share one `api.items` review with `no_path_found`. The `/profile` handler has the path `api.profile -> helper.parse`. |
| `injection_reviews` | The parameter on line 10 and the decorator on line 12 both register `api.validate`, defined on line 5. |
| `provider_path_reviews` | One path starts at the shared provider, `api.validate -> helper.parse`. The unrelated function has no registration and is excluded. |

Match each injection review to its handler by `handler`. Match a site's
`function` to a provider review's `provider`. Keep the registration
separate from the call path. The example contains no direct call from
`api.items` to `api.validate`. Missing provider evidence never establishes
the absence of a path.

## Review a provider from a sibling module

For a separate example, save this as `project/src/api.py`.

```python
from fastapi import Depends, FastAPI
from helpers import validate as check
app = FastAPI()

@app.post("/submit")
def submit(key=Depends(check)): pass
```

Save the provider as `project/src/helpers.py` and put
`def parse(): pass` in `project/src/lib.py`.

```python
from lib import parse
async def validate(): parse()
```

Run either the full overview or a selected provider review.

```bash
depreach routes project --source src/api.py --app app --depends --target lib.parse --json
depreach routes project --source src/api.py --app app --handler api.submit --depends --provider helpers.validate --target lib.parse --json
```

Both reports identify `helpers.validate` at line 2 in `helpers.py`
and its registration at line 6 in `api.py`. Use the defining name for
`--provider`, even though the handler uses `check`. The provider path is
`helpers.validate -> lib.parse`. The handler itself has no such call.

The absolute import must precede the handler and resolve to one sibling
`.py` file in the same captured graph. Direct imports without an alias also
work. The provider must be an undecorated top-level function. The sibling
source is limited to 256 KiB and 20,000 AST nodes. Relative or dynamic
imports, provider re-exports, external packages, shadowed names and ambiguous modules
remain unresolved. The review does not consult the runtime import path.

A captured module can replace a provider before the application imports
it. For example, `import helpers as h` followed by `h.validate = other`
makes `helpers.validate` uncertain. The review reports `modified_provider`
and withholds that registration and path. Other verified providers remain
available. The check covers explicit attribute assignment and deletion,
simple module aliases and direct `setattr` or `delattr` calls. It follows
explicit absolute re-exports of module aliases across captured files.
For example, if `bridge.py` imports `helpers`, then `from bridge import
helpers as h` followed by `h.validate = other` also triggers this check.
This does not enable selecting a re-exported provider. An unknown
attribute name affects the whole module. The check is conservative across
branches and import order. It cannot model arbitrary runtime changes.

The write check uses the existing capture once per review, with a shared
budget of 500,000 syntax nodes, alias edges and attribute checks. If it
cannot finish, `provider_write_limit` marks unresolved imported providers.

## Limits and exit codes

The review shares one bounded source snapshot and graph. It covers up to
512 expanded route registrations, 128 dependency sites per handler and 128
distinct provider path reviews across the application, in sorted handler
order and site order within each handler. Excess provider paths are omitted.
Their registration sites remain visible with `provider_path_limit` on the
affected injection reviews. Paths contain at most 128 names. Only immediate
registrations are considered. See [FastAPI support and limits](FASTAPI.md)
for supported syntax, source identity checks and discovery gaps.

Exit 0 requires complete discovery and conclusive reviews without gaps.
A handler with no supported registrations can have `none_found`. Exit 3
preserves available results when discovery is partial, a declaration is
dynamic, the snapshot fails or any path is unresolved or unsupported.
Check each review's status and reasons even when discovery reports
`candidates`. Exit 2 indicates invalid arguments. Supply exactly one target
and omit individual handler and provider selectors. Omit `--depends` to
keep the existing handler-only review.
