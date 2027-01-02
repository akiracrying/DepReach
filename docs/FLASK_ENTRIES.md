# Conditional Flask entries

Save this as `demo/app.py` in an otherwise empty directory.

```python
from flask import Flask
app = Flask(__name__)
@app.route('/private')
def show():
    return helper()
def helper():
    return sink()
def sink():
    pass
```

From the repository root in the project environment, run either command offline.

```sh
python -m scripts.flask_review demo --source app.py --app app --target app.sink
python -m scripts.flask_review demo --source app.py --app app --target app.sink --json
```

Expect a conditional GET path `app.show -> app.helper -> app.sink`. The command
selects handlers automatically without importing Flask or executing the application.
It handles literal route decorators, explicit add_url_rule calls and a bounded
subset of Blueprint registrations including one local sibling. Dynamic factories,
implicit methods and runtime dispatch are outside scope.

JSON schema version 1 separates registration candidates (`entries`), discovery
gaps (`reasons`), source hashes (`sources`) and each handler's static `review`.
A path is conditional on registration and execution. Missing paths never prove safety.
The summary displays up to 12 of 128 entries. Oversized JSON (over 256000 ASCII
characters) yields an output_limit gap. Exit 0 indicates candidates and 2 means
invalid arguments or no reportable candidates. Neither code is a release decision.

## Optional CI evidence

Add `--flask-entries web.py app` to an offline pinned-requirements scan with
`--python-reviewed-targets`, `--python-wheel-cache` and `--python-entrypoint app.main`.
The web handler must call the reviewed application function in a separate supported
module. A unique matched OSV record ID, reviewed wheel witness, installation,
inventory and application snapshot are required. Alias-only matches are withheld.
See `projects[].flask_entries` in summary.json and follow the finding fingerprint
to the existing witness. Excluded handlers have no confirmed join. An unknown
result leaves findings and policy unchanged.

## Registration corpus

Run `python -B -m scripts.evaluate_python_web_entries` from the source checkout.
Version 1 checks twelve synthetic Flask and Django registrations or groups,
including imported handlers, conflicting aliases and partial lists. Seven cases
expect uncertainty, including six complete abstentions. All stay in the denominator.
The evaluator checks qualified names, files, hashes, definition lines, verbs and
coverage status. It measures discovery only. It does not evaluate exploitability.

## Factory with a transitive call

From a clean source checkout with the development dependencies installed, run

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_flask_ci.py::test_corpus_separate_installations
python -B -m scripts.evaluate_python_web_entries
```

The test builds two temporary services from the `flask-factory` case in
[the corpus](../tests/python_web_entry_corpus/cases.json), a local advisory and
two synthetic wheels. Both services pin outer and inner at 1.0.0. The outer
wheel declares inner as a dependency. The scan uses `--flask-entries web.py create_app`
with the offline review options above. Both findings remain open and the High
threshold returns 1. Only billing has a conditional handler path
`views.show -> app.main -> outer.api.forward -> inner.core.run`. Check the
handler review up to app.main and the matching finding's witness steps for the
two wheel calls. The other service returns a constant and receives no path credit.
The dependency declaration and call chain are separate evidence.

For a local explanation, copy the three files from that case's files object
into an empty directory named billing and run

```sh
python -m scripts.flask_review billing --source web.py --app create_app --target app.main --explain-factory --json
```

Expect factory registration at web.py line 5 and a GET path from views.show to
app.main. This local command stops at the application helper. Check `factory`,
`sources`, `reasons` and each entry's review. Only an undecorated zero-argument
top-level create_app with a single Flask(__name__) assignment, direct registration
of one local and/or one sibling Blueprint and return of that same instance is
supported. Module initialization, factory invocation and production startup remain
unproven. In the evaluator's decisions, reassignment, conditional registration,
two instances and dynamic lookup all yield unknown with gaps. No path found
in the supported graph is a different observation.

## Two revisions and a release gate

Run the complete synthetic workflow from the source checkout in the development
environment. The test creates temporary projects, two pure Python wheel archives,
a reviewed catalog and an offline advisory snapshot. No target is executed.

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_python_web_integration.py
```

The walkthrough starts with these selections inside the synthetic checkout.
The target is the reviewed application function shared by both frameworks.

```sh
python -m scripts.flask_review checkout --source web.py --app app --target app.main
python -m scripts.django_review checkout --source urls.py --target app.main
```

For each revision the fixture invokes the CI parser with the equivalent of
the following arguments. Use a fresh output directory for each run. The test
uses `before` for GET and `after` for POST. Existing reports are read only.

```sh
python -m scripts.ci checkout --offline --advisories db.json --fail-on high \
  --python-reviewed-targets catalog.json --python-wheel-cache trusted-wheels \
  --python-entrypoint app.main --flask-entries web.py app --django-entries urls.py -o before
```

The high severity finding blocks both revisions with exit code 1. Keep that
code for the release gate even when a later explanation succeeds. Store reports
as CI artifacts even on policy failure. The default scan produces the same
findings bytes. An explanation does not change policy.

The following examples use the fixture's temporary paths. Set `BASE_SHA` and
`HEAD_SHA` to independently trusted SHA-256 digests of the respective
`summary.json` bytes. Select `ID` from the listing's fingerprint field.
The fixture computes local digests only for its own synthetic reports.
The reader needs the original aggregate and per-project findings files.

```sh
python -m scripts.python_web_review after --summary-sha256 "$HEAD_SHA" --json
python -m scripts.python_web_review after --summary-sha256 "$HEAD_SHA" --coverage
python -m scripts.python_web_review after --summary-sha256 "$HEAD_SHA" \
  --scope flask --explain "$ID" --handler web.show
python -m scripts.python_web_review after --summary-sha256 "$HEAD_SHA" \
  --compare before "$BASE_SHA" --json
```

Expect one distinct finding and two conditional handlers. The Flask path is
`web.show -> app.main -> outer.api.forward -> inner.core.run`. Django starts at
`urls.show`. Only Flask changes its registration. Compare handler and target
flags separately. Missing joins stay unknown. A stale report returns 4.
The scope choices are `all`, `flask` and `django`.

Coverage counts reviewed application entries per project, exact joins per
observed registration and projects with gaps. An absent report has no observed
registrations and contributes a gap. These denominators cover saved evidence
only. A conditional path can coexist with gaps. The reader accepts up to 128
projects, 4096 findings and 512 joins. Text lists up to 24 results.
