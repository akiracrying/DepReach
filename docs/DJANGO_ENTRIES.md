# Conditional Django views

Save this example as `demo/urls.py` in an otherwise empty directory.

```python
from django.urls import path
def view(request):
    return helper()
def helper():
    return sink()
def sink():
    pass
def uncertain(request):
    return callback()
urlpatterns = [path('private', view), path('', uncertain)]
```

From the repository root in the project environment, run offline.

```sh
python -m scripts.django_review demo --source urls.py --target urls.sink
python -m scripts.django_review demo --source urls.py --target urls.sink --json
```

Expect `urls.view -> urls.helper -> urls.sink` and an independent unknown
result for `urls.uncertain`. No Django installation, model or network is needed.
The URLconf is parsed as data. A static path proves neither active registration
nor execution.

Schema version 1 records source hashes, discovery reasons and a separate review
for each candidate. Plain functions have an unspecified verb. Direct View
subclasses can supply explicit verbs. Literal path and re_path registrations,
one sibling view module and one child URLconf are supported. Custom dispatch,
dynamic URL lists and deeper includes can leave gaps. If a captured source
changes before graph analysis, expect unknown with graph_input_mismatch.
A fresh invocation reads a new snapshot.

Text displays up to 12 of 128 candidates. JSON over 256000 ASCII characters
produces output_limit. Exit 0 means candidates were discovered. Invalid arguments
or no reportable candidates yield 2. Neither exit code expresses application risk.

## CI

Use `--django-entries urls.py` with an offline pinned-requirements scan and the
existing Python review flags. A view must call a supported reviewed entry such as
`app.main` in another module. The conditional join requires one exact matched
OSV ID and one wheel witness bound to the same application, inventory and installation.
`projects[].django_entries` points to the original finding by fingerprint.
Missing or ambiguous matches remain unknown. The option leaves the selected
entrypoints, findings, policy and the separate [Flask field](FLASK_ENTRIES.md) unchanged.

## Registration corpus

Run `python -B -m scripts.evaluate_python_web_entries` from the source checkout.
Version 1 checks sixteen synthetic Flask and Django registrations or groups,
including imported handlers, conflicting aliases and partial lists. Nine cases
expect uncertainty, including eight complete abstentions. All stay in the denominator.
The evaluator checks qualified names, files, hashes, definition lines, verbs and
coverage status. It measures discovery only. It does not evaluate exploitability.

## Class view walkthrough

From the checkout with development dependencies installed, replay a fresh
temporary scan, an explanation and a comparison using authored wheel archives.

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_python_web_review.py::test_django_upgrade_journey
```

The [fixture](../tests/test_django_review.py) imports Page from views.py into
urls.py and binds it with `path('private', Page.as_view())`. The top-level
class inherits directly from django.views.View (one import alias is allowed).
A same-file class must precede registration. A sibling must be a captured
root-level module imported with `from views import Page`. Keep source hashes
for the URLconf and handler separate. Only explicitly defined HTTP methods
with positional instance and request parameters are candidates. Mixins,
custom dispatch, decorators, reassignment, factory arguments and unavailable
modules can prevent a conclusion. No implicit HEAD or runtime startup is inferred.

Use the actual report directories, independently trusted summary digests and
the finding fingerprint from your saved CI report in place of these variables.

```sh
python -m scripts.python_web_review before --summary-sha256 "$BASE_SHA" --scope django --explain "$ID" --handler views.Page.get --json
python -m scripts.python_web_review before --summary-sha256 "$BASE_SHA" --scope django --coverage
python -m scripts.python_web_review upgraded --summary-sha256 "$HEAD_SHA" --scope django --compare before "$BASE_SHA" --json
```

GET reaches views.helper and app.main conditionally. The wheel witness continues
through outer.api.forward to inner.core.run. The outer wheel separately declares
inner==1.0.0. POST returns a constant. Expect one exact join for two observed
registrations. Recognized handlers count distinct joined project, source and
handler tuples. Projects with unresolved dispatch include present reports
without a verifiable join or with discovery gaps. Missing reports count separately.

The test manually changes the inner pin to 1.3.0. This clears the synthetic
advisory but conflicts with the original outer requirement. No compatible
replacement wheel or successful installation is established. The comparison
returns unknown for one-sided evidence. A renamed class or missing registration
also cannot establish remediation. Preserve the scanner gate independently.

## Compare revisions

Follow the [two-revision workflow](FLASK_ENTRIES.md#two-revisions-and-a-release-gate)
to run both frameworks with the same reviewed application entry, inspect the
wheel path and check the release gate. Use `--scope django` and select
`urls.show` for the Django explanation. The synthetic Django registration
stays unchanged while the Flask verb changes.
