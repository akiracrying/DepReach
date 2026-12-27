# Reproduce the call adapter checks

The [capability matrix](CAPABILITIES.md) describes the development CLI.
It groups inputs by what DepReach can infer from them. One ecosystem
can have several rows. For example, `go.mod` can support an update,
while `go-deps.json` supplies build evidence for a call review.

## Inspect without scanning

```bash
depreach capabilities
depreach capabilities --calls
depreach capabilities ruby
depreach capabilities --format json -o capabilities.json
depreach capabilities --format html -o capabilities.html
```

The query reads a packaged catalog. It works offline and does not
inspect the current project or test which extras are installed. Open
the HTML locally to search inputs, compare features and inspect
requirements. The JSON object has schema 1 and an `adapters` array.
A null `calls` or `repair` means the feature is unavailable on that input.
Use a fresh output filename for each export.

## Run the controls

Use a trusted development checkout, an isolated CPython environment
and the parser extras. Install dependencies before going offline.

```bash
python -m pip install -e '.[dev,node,rust,php,ruby]'
python -m tests.adapter_matrix --output reports/adapter-run-01
```

Choose a new directory. The command selects exact tests from the
[control catalog](../tests/adapter_cases.py) and writes `summary.md`
and `summary.json`. A missing test, unexpected skip, failed assertion,
setup error or failed pytest session fails the run. The same command
runs on Ubuntu with Python 3.11 in the [test workflow](../.github/workflows/tests.yml).
These controls need no live provider, production source, package registry
or native compiler. The native comparison steps are separate.

## Authored baseline

The local run used CPython 3.11 on Windows. The table counts one
expectation per input class and adapter. Each row has a positive path, a
negative input, an uncertain case and an excluded case.

| Adapter | Cases | Decisions | Abstentions | Excluded | Failed checks | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 4 | 1 | 2 | 1 | 0 | 0 | 0 |
| npm | 4 | 1 | 2 | 1 | 0 | 0 | 0 |
| Go | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| JVM with Maven | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| JVM with Gradle | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| .NET | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Rust | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| PHP | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Ruby | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Dart with Pub | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| SwiftPM | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| Erlang with Rebar3 | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| R with renv | 4 | 2 | 1 | 1 | 0 | 0 | 0 |
| **Total** | **52** | **24** | **15** | **13** | **0** | **0** | **0** |

- Decisions count passing assertions for `reachable`,
  `reviewed_static_path` or `no_path_found`. A modeled path does
  not establish exploitability.
- Abstentions count passing `unknown` assertions. The Python and npm
  unused-call controls both require uncertainty. The runner does not
  turn either into a negative conclusion.
- Exclusions cover intentionally unsupported or rejected inputs.
  They are executed checks. Skips are unexecuted or incomplete checks.
- Failed checks count assertion or test failures. Errors cover setup or
  teardown failures. Inspect pytest output and the exact test ID in the
  JSON to diagnose a mismatch. A failing assertion can also concern
  policy, provenance or an export.

These are selected regression controls. They cannot estimate production
precision, recall or runtime coverage. The Maven controls use synthetic
decoded classes. The Gradle controls use authored class files and an
approved runtime selection with a second copy in tests. The Dart controls
use a captured call format and hashed UTF-8 fixtures with UTF-16 offsets.
The SwiftPM controls use authored raw SIL and separate checkout approvals.
The [Erlang controls](REBAR_LOCK.md#review-compiled-erlang-calls) use
authored BEAM bytes and a reviewed graph of application aliases.
The [R controls](RENV_LOCK.md#review-r-namespace-calls) compare namespace
calls with an unused target and a nested call passed as a lazy argument.
Independent native checks compare real compiler output
or interpreter traces on authored fixtures. See the [roadmap](ROADMAP.md)
for independent application labels and release criteria.
