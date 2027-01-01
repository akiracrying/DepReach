# Rehearse a temporary preview limit offline

From a trusted DepReach checkout with its Python dependencies installed,
choose a new output directory under an existing, trusted parent.

```bash
python -B -m scripts.temporary_protection_demo --output preview-evidence
```

The command creates a disposable Python app and two service inventories.
It accepts no project, response, test command or source input. Only the
evidence directory remains. Exit 0 means the rehearsal matched all expected
outcomes, including the initial policy failures. Exit 1 withholds removal.
The demo builds the entire report privately on the destination filesystem.
It publishes the directory in one exclusive rename after all writes and checks
succeed. A failed scan or write leaves no new final report. An existing
destination is preserved, even if it appears during the run. The demo
withholds publication if the platform lacks exclusive directory rename
support. Use Windows, Linux with renameat2 or macOS with renamex_np.

## What happens

1. The fictional advisory `DEMO-PREVIEW-1` lists version `1.0.0` of
   `fictional-preview` with no known fix. Each service has one locked copy.
   The original checks cover empty, small and 1,024-byte documents. The
   retained regression requires a 1,025-byte document to skip preview.
   Both copies fail that regression before protection.
2. A recorded choice selects exactly `preview_max_bytes` with integer
   limit 1024. The only possible change is a prewritten guard in
   `preview.py`. Larger documents lose optional previews. No model supplies
   code, commands or paths. The original checks and regression now pass.
   The dependency risk stays open on both copies.
3. The fixture updates the web lock to the fictional fixed release
   `1.1.0`. The worker still has the affected copy, so removal is blocked.
4. After the worker update, both inventories must pass a fresh scan.
   A separate candidate restores the exact original bytes. Both suites
   must pass for both services without the guard. The demo checks the
   source and scan evidence again before replacing the disposable file.

| Scan directory | Affected copies | DepReach CI exit |
| --- | ---: | ---: |
| `before/` | 2 | 1 |
| `protected/` | 2 | 1 |
| `mixed/` | 1 | 1 |
| `fixed/` | 0 | 0 |

## Review the evidence

Compare `protect.diff` with `remove.diff`. Read `protection.json` for the
fictional owner, review deadline, recorded choice, advisory, test outcomes
and SHA-256 digests. The deadline is illustrative and never authorizes
automatic removal. The final `result.json` includes the intermediate refusal,
clean rescan, restored digest and regression results. Identify a copy by its
manifest, package URL and component reference together. Identical versions
in separate services can share the same component reference.

The demo hashes the validated summary, findings and both SBOMs as it
reads each phase, then records all phase files before advancing. The
`evidence_sha256` map covers the four scan directories, advisory snapshot,
protection record and initial diff. The final check also covers the result
and removal diff before publication.

Each scan runs DepReach CI with `--offline --advisories`, `--fail-on any`
and `--require-complete`. Inspect the actual `summary.json`, `findings.json`
and both project SBOMs in each directory. Missing evidence, incomplete
coverage, unexpected identities, changed lock or source bytes and failed
checks prevent a removal diff.

## Scope

All inputs are authored fixtures. The two lockfiles represent installations
without installing anything. Fixed Python test doubles simulate old and
new renderer behavior. An isolated interpreter runs only trusted fixture
constants after checking the corresponding source bytes. No scanned package,
model, registry, repository operation or draft request is involved.

The diffs, tests and offline scans are real. The release, advisory snapshot,
review choice and owner are fictional. Coverage applies only to these two
inputs and this advisory. The exercise cannot establish production safety,
runtime reachability or exploitability. The local hashes are consistency
checks and provide no independent authentication.

## Preview a limit on a selected local wrapper

This separate command reads one explicit Python file and a trusted JSON rule
outside the checkout. It writes one JSON object to stdout with `diff`,
`original_sha256` and `candidate_sha256`. By default it writes no files.
It never imports the application, runs tests, downloads packages or contacts a model.
A preview does not authorize an edit, resolve an advisory or change CI policy.

### Offline audio example

Use a trusted DepReach checkout and interpreter. Create an empty directory
named `audio-example` alongside a separate `audio-rule.json` in the current
working directory. Save the following as `audio-example/audio.py` with
LF endings, both blank lines and one final newline. The fictional audio
library need not exist.

```python
from imaginary_audio import waveform


def thumbnail(clip: bytes):
    return waveform(clip)
```

Save this fixture as `audio-rule.json`. Its deliberately distant review date
is for replay only. For a real preview, the host reviewer must inspect the
exact original bytes, approve the bound and confirm that callers can handle
`None` instead of a waveform. Keep the approved rule outside the scanned
project and under host control. Never generate approval from unreviewed
checkout contents.

```json
{
  "source": "audio.py",
  "original_sha256": "930bd1f7f087f55bba2b954008d7b3f4afbd79c3151a01a42f47c4f4f6a38f95",
  "function": "thumbnail",
  "parameter": "clip",
  "module": "imaginary_audio",
  "callee": "waveform",
  "advisory": "DEMO-AUDIO-7",
  "owner": "media-team",
  "review_by": "2099-01-31",
  "max_bytes": 4096,
  "fallback": null
}
```

```bash
python -B -m scripts.temporary_protection audio-example --source audio.py --rule audio-rule.json --choice limit_bytes
```

The proposed guard returns `None` for clips larger than 4,096 bytes.
The exact boundary still delegates to `waveform`. The diff may include
private source context. Keep it local. Only the exact token `limit_bytes`
may come from an untrusted suggestion. Pass it as one argument without shell
interpolation. The host supplies all paths, identifiers and rule fields.

### Preview the inverse edit offline

Keep the original `audio-rule.json` unchanged. The forward preview leaves
the source untouched. For the reverse example, save this protected fixture
as `audio-protected/audio.py` in a separate directory, again with LF endings,
two blank lines and one final newline.

```python
from imaginary_audio import waveform


def thumbnail(clip: bytes):
    if len(clip) > 4096:
        return None
    return waveform(clip)
```

```bash
python -B -m scripts.temporary_protection audio-protected --source audio.py --rule audio-rule.json --choice limit_bytes --inverse
```

Only the host selects `--inverse`. The command accepts no patch input.
It reconstructs the original in memory, checks its digest and structure,
then generates the forward edit again. The entire protected file must
match those generated bytes. A moved or duplicated guard, changed bound,
different line endings or expired rule withholds the preview.

In both directions, `original_sha256` hashes the selected file and
`candidate_sha256` hashes the proposed result. The inverse swaps the
forward hashes and shows only the two guard lines as deletions. The rule
always pins the unprotected file. A protected input may exceed the original
16 KiB limit only by the exact size of the generated guard.

An inverse preview does not authorize removal. It checks no installed
versions, runs no tests, changes no files and closes no findings. A separate
review must verify every affected copy and the retained regression before
any decision to remove protection.

### Export a candidate for isolated testing

The host can add `--candidate-dir DIR` to either preview. Choose a new
directory outside the selected project, under an existing trusted local
parent. Restrict access to that parent, especially on systems using
inherited permissions. The export contains source code and diff context.
Keep it out of public artifacts.

Using both audio fixtures above and the same reviewed rule, run these
commands from the trusted checkout with fresh destinations.

```bash
python -B -m scripts.temporary_protection audio-example --source audio.py --rule audio-rule.json --choice limit_bytes --candidate-dir audio-forward
python -B -m scripts.temporary_protection audio-protected --source audio.py --rule audio-rule.json --choice limit_bytes --inverse --candidate-dir audio-reverse
```

Compare `audio-forward/candidate.py` with `audio-protected/audio.py` and
`audio-reverse/candidate.py` with `audio-example/audio.py`. Each pair must
match byte for byte. The original files stay unchanged. Each directory
also contains `review.json`, the same three fields printed to stdout.
No other project files are copied.

Repeating either command with its existing destination exits 1 and leaves
that directory intact. To exercise a digest mismatch, use the protected
file in forward mode with a new destination. This command should exit 1
without creating `audio-refused`.

```bash
python -B -m scripts.temporary_protection audio-protected --source audio.py --rule audio-rule.json --choice limit_bytes --candidate-dir audio-refused
```

The command computes the candidate from the reviewed inputs, checks the
source and staged candidate hashes and publishes both files together using
the exclusive rename described above. No patch file is accepted. Export
does not run the candidate or any tests, verify a fix or grant approval
to apply or remove a restriction.

### Preview limits

- Select a relative `.py` path using forward slashes. Use local regular
  files without links or redirected parents. The original source limit is 16 KiB
  and the strict UTF-8 JSON rule limit is 8 KiB. Every shown field is
  required. Duplicate keys and additional fields are rejected.
- The module must contain only one direct import and one plain top-level
  function matching the example. Use a single `bytes` parameter, no return
  annotation, one four-space-indented return line and a direct call with
  that parameter. Use printable ASCII without comments or tabs and consistent
  LF or CRLF endings including a final newline.
- The host may approve an integer bound from 1 to 16,777,216 bytes.
  The only fallback is JSON `null`. The review date is inclusive in UTC.
  The annotation and imported implementation are not verified at runtime.
  The rule binds a reviewed file by digest and relative path. It is not
  a signature or evidence of an installed package.
- Exit 0 means a preview was generated. Exit 1 withholds the preview on
  invalid evidence or unsupported input. Invalid CLI usage exits 2.

### Bind a forward preview to one open CI risk

Use `--risk-report DIR` and `--risk-scope FILE` together for a read-only
preview. The result still contains only the two hashes and diff. This mode
rejects `--inverse` and `--candidate-dir`. Omitting both risk flags retains
the original standalone behavior without checking an advisory.

The host must supply an independent selection outside the report and the
project. Pin the exact rule and CI summary bytes with SHA-256. Attest the
scan date in UTC (`scanned_on` must be today) and select the CI project
directory, project-relative lock path, versioned PURL, component reference
and advisory. The host reviews the mapping from wrapper to installation.
DepReach never infers that mapping from an import. A digest or date copied
from an untrusted source provides no authenticity or freshness guarantee.

This first profile accepts complete, unapplied, inventory-only Python
`uv.lock` projects with adjacent `pyproject.toml`, development dependencies
included and an offline OSV snapshot. Use a fresh full-root CI scan without
release planning. The source must sit under exactly one selected project.
The check validates the saved CI evidence, compares current inventories
and requires one matching component, finding and open risk in that project.
Two projects may share a package reference. Ambiguity within the selected
project withholds the preview. Limits are 8 KiB for the scope, 8 MiB per
report file and 32 MiB total for the report files read.

Only an active host mitigation stating `no_fix_available` with the same
owner, advisory and review date as the rule qualifies. An absent fix hint
does not establish this. Unknown fix status, a possible fix, partial scans
and stale inputs withhold the diff. The risk remains open. Lock evidence
does not prove an installed runtime tree, reachability or exploitability.

#### Offline example with two services

Run the following Bash commands in a trusted checkout using an isolated
Python environment. The example uses the fictional lockfiles above and
creates a fresh `risk-example` directory. Only this fixture creates its
own trust inputs. Never auto-approve a report from an untrusted project.

```bash
python -B - <<'PY'
from pathlib import Path
import json
from scripts import temporary_protection_demo as fixture

base = Path("risk-example")
base.mkdir()
for name in ("web", "worker"):
    service = base / "app" / name
    service.mkdir(parents=True)
    (service / "pyproject.toml").write_bytes(fixture.PROJECT)
    (service / "uv.lock").write_bytes(fixture._lock(fixture.OLD))
(base / "app/web/audio.py").write_bytes(
    b"from imaginary_audio import waveform\n\n\ndef thumbnail(clip: bytes):\n    return waveform(clip)\n")
(base / "snapshot.json").write_bytes(fixture.SNAPSHOT)
review = dict(owner="media-team", advisory="DEMO-PREVIEW-1", review_by="2099-01-31")
rule = dict(**review, source="web/audio.py", function="thumbnail", parameter="clip",
            module="imaginary_audio", callee="waveform", max_bytes=4096, fallback=None,
            original_sha256="930bd1f7f087f55bba2b954008d7b3f4afbd79c3151a01a42f47c4f4f6a38f95")
(base / "rule.json").write_text(json.dumps(rule), encoding="utf-8")
entry = dict(**review, purl="pkg:pypi/fictional-preview@1.0.0", upstream="no_fix_available",
             reference="https://example.org/demo", measures=["Review the byte limit."])
(base / "policy.json").write_text(json.dumps(dict(schema_version=1, mitigations=[entry])), encoding="utf-8")
PY
python -B -m depreach ci risk-example/app --offline --advisories risk-example/snapshot.json --mitigations risk-example/policy.json -o risk-example/report
```

Check both open risks. Select only the web copy for this preview.

```bash
python -B - <<'PY'
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import json

base = Path("risk-example")
scope = dict(scanned_on=datetime.now(timezone.utc).date().isoformat(),
             summary_sha256=sha256((base / "report/summary.json").read_bytes()).hexdigest(),
             rule_sha256=sha256((base / "rule.json").read_bytes()).hexdigest(),
             project="project-0001", manifest="web/uv.lock", advisory="DEMO-PREVIEW-1",
             purl="pkg:pypi/fictional-preview@1.0.0", component_ref="python:fictional-preview@1.0.0#1")
(base / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
PY
python -B -m scripts.temporary_protection risk-example/app --source web/audio.py --rule risk-example/rule.json --choice limit_bytes --risk-report risk-example/report --risk-scope risk-example/scope.json
```

Expect a diff that adds the 4,096-byte guard. Changing only the selection
to `project-0002` or the version to `1.1.0` must yield exit 1 without a diff.
Neither service changes.

### Ask for one optional recorded choice

From the same two-service example, a trusted host can opt in to
[protection advice](../scripts/protection_advice.py). Authenticate the
scope file, report, reviewed rule and checkout independently and keep
them immutable. The bridge verifies the exact open risk, current scan,
inventory and source before calling the host once. It offers only the
preapproved byte limit and abstention.

```python
from pathlib import Path
from scripts.protection_advice import propose


def recorded(facts):
    assert facts == {"fix_status": "no_fix_available", "input": "bytes",
                     "choices": ["limit_bytes", "abstain"]}
    return b'{"choice":"limit_bytes"}'


base = Path("risk-example")
candidate = propose(base / "app", source="web/audio.py", rule_path=base / "rule.json",
                    risk_report=base / "report", risk_scope=base / "scope.json",
                    advise=recorded)
assert b"if len(clip) > 4096:" in candidate
```

The example uses a local recording. No provider is configured. The callback
receives exactly the fixed facts shown above. Never attach source, paths,
identifiers, hashes or advisory text. The host must enforce a deadline and
bound the reply before buffering it. Return at most 64 bytes of UTF-8 JSON
with one unique `choice` field. `{"choice":"abstain"}` returns `None`.
Malformed replies, extra fields, callback errors and failed evidence checks
raise a generic `ValueError`. No retries occur.

A positive selection triggers another full check against the original
scope and rule. Only the trusted local rule determines the threshold and
edit. The host receives candidate bytes in memory for isolated testing.
No files, policy outcomes or open risks change. Owner review, testing
and approval remain separate.

### Export a candidate from a recorded offline decision

Continue the two-service example using the same authenticated inputs.
Keep the decision in a separate regular file outside the checkout and
report. The host chooses all paths and keeps the inputs immutable.

```bash
python -B -c "from pathlib import Path; import json; json.dump(dict(choice='limit_bytes'), Path('risk-example/decision.json').open('x', encoding='utf-8'))"
python -B -m scripts.protection_advice risk-example/app --source web/audio.py --rule risk-example/rule.json --risk-report risk-example/report --risk-scope risk-example/scope.json --decision risk-example/decision.json --candidate-dir risk-example/selected
```

The decision uses the same strict 64-byte JSON format as the callback.
Only `{"choice":"limit_bytes"}` selects an export. Choose a fresh directory
under an existing trusted parent outside both checkout and report.
Exit 0 produces exactly `candidate.py` and `review.json` with the original
and candidate hashes and diff. Abstention, extra fields, stale evidence
and occupied destinations exit 1 without publishing a candidate.
Invalid arguments exit 2. The command accepts no prompt or model command.
It leaves the checkout, blocked CI result and open risk unchanged.
Review and approval remain separate from this offline selection.

### Compare isolated checks for owner review

The trusted host can compare the forward export with a saved receipt from
its isolated runner. Authenticate the runner, checkout revision, environment
(image, dependencies and checker), unchanged suite, test count, retained
regression and receipt digest independently. Never derive trusted pins from
the submitted receipt. A digest alone cannot authenticate its producer.
Keep the checkout, evidence and export immutable throughout the comparison.

```python
from scripts.protection_checks import compare

recommendation = compare(
    base / "app", source="web/audio.py", rule_path=base / "rule.json",
    risk_report=base / "report", risk_scope=base / "scope.json",
    candidate_dir=base / "selected", receipt=verified_receipt_bytes,
    receipt_sha256=receipt_pin, revision=commit_sha, environment_sha256=environment_pin,
    suite_sha256=suite_pin, tests=test_count, regression_sha256=regression_pin,
)
```

Use a 40-character lowercase commit SHA and lowercase SHA-256 pins.
The strict UTF-8 JSON receipt (at most 8192 bytes) follows the
[authored example](../tests/test_protection_checks.py) with schema
`depreach.protection-checks.v1`. Its four hashes cover the original,
candidate, exact exported review including the diff, and risk scope.
Each side binds the same identities to its own isolated snapshot.
Use a clean source tree without excluded entries such as `.git`.
Only the selected module changes between snapshots.

The unchanged suite must pass on both sides with zero skips and the
expected positive test count. The separately retained regression must
fail before with `oversize_forwarded` and pass after with a null reason.
Any discrepancy raises `ValueError`. The only recommendation is
`recommend_owner_review`. It grants no permission to apply the change
and leaves the risk open and the CI decision intact.

#### Compare four separately authenticated results

When the runner supplies separate results, pass each as a tuple of the
exact JSON bytes and its independently authenticated SHA-256 digest.
The host verifies provenance and completeness for all four results.
Do not calculate a trusted pin from untrusted input. Each result follows
the same UTF-8 and 8192-byte limits as the combined receipt.

```python
from scripts.protection_checks import compare_results

recommendation = compare_results(
    base / "app", source="web/audio.py", rule_path=base / "rule.json",
    risk_report=base / "report", risk_scope=base / "scope.json",
    candidate_dir=base / "selected", revision=commit_sha, environment_sha256=environment_pin,
    suite_sha256=suite_pin, tests=test_count, regression_sha256=regression_pin,
    before_suite=original_suite, before_regression=original_regression,
    after_suite=guarded_suite, after_regression=guarded_regression,
)
```

Each JSON object carries `side` (`before` or `after`), `revision`,
`environment_sha256`, `snapshot_sha256`, `original_sha256`,
`candidate_sha256`, `review_sha256` and `scope_sha256`.
Suite results add exactly `tests`, `suite_sha256`, `status`, `exit_code`
and `skipped`. Regression results add exactly `regression_sha256`,
`regression` and `reason`. Both results for a side must describe the
same snapshot. The same comparison rules apply to both APIs.
Neither API issues an authenticated receipt or applies the candidate.

The offline rehearsal runs fixed, authored fixture functions matching
the two expected source texts. A 4096-byte clip reaches the test double
in both versions. A 4097-byte clip reaches it only in the original.
The fixture simulates host authentication. No checkout or exported code
is loaded or executed.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_protection_checks.py
```

### Prepare a forward review packet for the owner

Call [owner_packet](../scripts/protection_review.py) with the same trusted
inputs as the four-result forward comparison. The host authenticates the
selection, rule, evidence and result pins and keeps every input immutable.
The function runs the comparison itself and rechecks the export, scan
and both snapshots before returning a fresh dictionary.

```python
from scripts.protection_review import owner_packet

packet = owner_packet(
    base / "app", source="web/audio.py", rule_path=base / "rule.json",
    risk_report=base / "report", risk_scope=base / "scope.json",
    candidate_dir=base / "selected", revision=commit_sha, environment_sha256=environment_pin,
    suite_sha256=suite_pin, tests=test_count, regression_sha256=regression_pin,
    before_suite=original_suite, before_regression=original_regression,
    after_suite=guarded_suite, after_regression=guarded_regression,
)
```

The `depreach.protection-review.v1` packet selects one installation by
its one-based project number within the pinned scan, versioned PURL and
component reference. Another project can share the same reference.
The packet includes the advisory, rule owner, inclusive UTC review date,
byte limit, revision and SHA-256 digests of the rule, scope, original,
candidate, review and four individual results. It omits paths, source,
diff text and prompts. Inspect the matching diff separately before deciding.

The recommendation remains `recommend_owner_review`, the risk stays
`open` and approval remains `outstanding`. The packet cannot authorize
application or alter CI policy. Missing results, ambiguous evidence, drift
or an expired review date raise `ValueError`. Repeat the checks at review
time. A saved packet cannot establish current validity.

Run the [offline rehearsal](../tests/test_protection_review.py) with
`python -B -m pytest -p no:cacheprovider -q tests/test_protection_review.py`.

#### Print the owner packet in offline CI

Run the trusted module from a trusted environment outside the scanned
checkout. Keep the approved inputs immutable. Supply the five lowercase
SHA-256 values independently from authenticated CI records. Computing them
from the received files alone cannot authenticate a run.

The host manifest is a strict UTF-8 JSON object containing exactly
`revision`, `environment_sha256`, `suite_sha256`, `tests` and
`regression_sha256` with the same values and types as the forward API.
Supply each of the four result objects described above in a separate
file. All five files must be distinct regular files of at most 8192 bytes
each, outside the checkout, scan report and candidate directory. Links
and duplicate keys are rejected. Select paths through arguments only.

```bash
python -B -m scripts.protection_review risk-example/app \
  --source web/audio.py --rule risk-example/rule.json \
  --risk-report risk-example/report --risk-scope risk-example/scope.json \
  --candidate-dir risk-example/selected \
  --manifest "$CHECKS/manifest.json" --manifest-sha256 "$MANIFEST_SHA256" \
  --before-suite "$CHECKS/before_suite.json" --before-suite-sha256 "$BEFORE_SUITE_SHA256" \
  --before-regression "$CHECKS/before_regression.json" --before-regression-sha256 "$BEFORE_REGRESSION_SHA256" \
  --after-suite "$CHECKS/after_suite.json" --after-suite-sha256 "$AFTER_SUITE_SHA256" \
  --after-regression "$CHECKS/after_regression.json" --after-regression-sha256 "$AFTER_REGRESSION_SHA256"
```

Set `CHECKS` to the trusted evidence directory. Exit 0 prints one JSON
packet on standard output. Exit 1 withholds the packet on invalid or
changed evidence. Invalid arguments exit 2. Both failures leave standard
output empty and print a generic diagnostic on standard error. The command
writes no artifact and runs no tests. On Windows, CPython may use a fixed
system command to probe the OS version during packaging platform detection.
The review command accepts no executable or command from the project or
evidence. The original CI decision stands regardless of the review
command's exit code.

### Request inverse bytes for isolated tests after an upgrade

The trusted host can call `scripts.protection_cleanup.propose`. This offline
Python API returns only the exact unprotected source bytes for a separate
test environment. It never writes the candidate, runs project code, launches
tests, approves removal or closes a finding. A failed check raises
`ValueError` without returning bytes.

The host must authenticate the prior affected and fresh current CI runs,
the rule and their SHA-256 digests independently. Pass today's UTC scan
date from trusted CI and the exact OSV snapshot used for the current scan.
Never derive trust from a directory supplied by the scanned project.
The API checks consistency against the host pins. It cannot authenticate
who issued them or when the scan actually ran.

Supply a tuple of 1 to 16 reviewed `Installation` records covering all
projects in both runs. Each record names the artifact directory, lock path,
old PURL and component reference, and the independently reviewed fixed PURL
and reference. Review the fix for the exact advisory and version in **each**
service. The source must have exactly one owning project. This narrow profile
requires one registry copy of the same PyPI package per service, complete
`uv.lock` inventories, unchanged project identities, and a clean current
report. The current snapshot must be an OSV array of at most 4,096 records
and 8 MiB. It must still match the old version and advisory and have no
matches or lookup gaps for the selected new versions. Every version must
increase. No finding disappearing on its own qualifies a release.

For each service, the prior and current SBOMs must identify the same root
application in `metadata.component`. The root must have a nonempty name,
type `application` and reference `python:root`. If uv records an application
version, it must be present and identical in both reports. Dependency
versions can advance independently. Replacing the worker application at
the same lock path withholds the candidate even when its fresh report
contains the expected fixed dependency and no findings.

#### Rehearse two upgrades

Start with the unmodified [two-service example](#offline-example-with-two-services)
above. In this disposable fixture only, prepare a separate protected checkout,
update both lockfiles and create the new advisory snapshot. The first
report stays unchanged. These commands create test inputs and call the
actual offline CI scanner.

```bash
python -B - <<'PY'
from pathlib import Path
import json
from scripts import temporary_protection_demo as fixture

base = Path("risk-example")
app = base / "upgraded"
app.mkdir()
for name, version in (("web", "1.1.0"), ("worker", "1.2.0")):
    service = app / name
    service.mkdir()
    (service / "pyproject.toml").write_bytes(fixture.PROJECT)
    (service / "uv.lock").write_bytes(fixture._lock(version))
(app / "web/audio.py").write_bytes(
    b"from imaginary_audio import waveform\n\n\ndef thumbnail(clip: bytes):\n"
    b"    if len(clip) > 4096:\n        return None\n    return waveform(clip)\n")
records = json.loads(fixture.SNAPSHOT)
records[0]["affected"][0] = {
    "package": {"ecosystem": "PyPI", "name": "fictional-preview"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}],
}
(base / "updated.json").write_text(json.dumps(records), encoding="utf-8")
PY
python -B -m depreach ci risk-example/upgraded --offline --advisories risk-example/updated.json -o risk-example/current
```

For this authored example, use the earlier scope and the digest from the
run just created. The two fixed versions are explicit host inputs.

```bash
python -B - <<'PY'
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from scripts.protection_cleanup import Installation, propose

base = Path("risk-example")
scope = json.loads((base / "scope.json").read_bytes())
copies = tuple(
    Installation(project, manifest,
                 "pkg:pypi/fictional-preview@1.0.0", "python:fictional-preview@1.0.0#1",
                 "pkg:pypi/fictional-preview@" + version, "python:fictional-preview@" + version + "#1")
    for project, manifest, version in (
        ("project-0001", "web/uv.lock", "1.1.0"),
        ("project-0002", "worker/uv.lock", "1.2.0"),
    )
)
candidate = propose(
    base / "upgraded", source="web/audio.py", rule_path=base / "rule.json",
    rule_sha256=scope["rule_sha256"], prior_report=base / "report",
    prior_sha256=scope["summary_sha256"], current_report=base / "current",
    current_sha256=sha256((base / "current/summary.json").read_bytes()).hexdigest(),
    scanned_on=datetime.now(timezone.utc).date().isoformat(),
    snapshot=base / "updated.json", installations=copies,
)
assert candidate == (base / "app/web/audio.py").read_bytes()
assert b"return None" in (base / "upgraded/web/audio.py").read_bytes()
print("Exact inverse candidate available in memory for testing.")
PY
```

Omitting the worker record, changing either current lock or moving the
guard withholds the candidate. A lockfile describes the selected inventory.
Deployment state, upstream review and the regression suite remain separate
host responsibilities.

### Export the verified inverse for isolated testing

Continue the two-service example above. These commands recreate that selection
for this disposable example only.

```bash
python -B - <<'PY'
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

base = Path("risk-example")
prior = json.loads((base / "scope.json").read_bytes())
installations = []
for number, service, version in ((1, "web", "1.1.0"), (2, "worker", "1.2.0")):
    installations.append(dict(
        project=f"project-{number:04d}", manifest=f"{service}/uv.lock",
        affected_purl="pkg:pypi/fictional-preview@1.0.0", affected_ref="python:fictional-preview@1.0.0#1",
        fixed_purl=f"pkg:pypi/fictional-preview@{version}", fixed_ref=f"python:fictional-preview@{version}#1",
    ))
pins = dict(rule_sha256=prior["rule_sha256"], prior_sha256=prior["summary_sha256"],
            current_sha256=sha256((base / "current/summary.json").read_bytes()).hexdigest(),
            scanned_on=datetime.now(timezone.utc).date().isoformat(), installations=installations)
with (base / "cleanup.json").open("x", encoding="utf-8") as stream:
    json.dump(pins, stream)
PY
python -B -m scripts.protection_cleanup risk-example/upgraded --source web/audio.py --rule risk-example/rule.json --prior-report risk-example/report --current-report risk-example/current --snapshot risk-example/updated.json --scope risk-example/cleanup.json --candidate-dir risk-example/inverse
```

The trusted host chooses every path and supplies the external scope
independently of the checkout and both reports. Use strict UTF-8 JSON
up to 64 KiB with exactly the keys above, no duplicates, lowercase SHA-256
values for the rule and both summary files, today's UTC scan date and
1 to 16 reviewed installations. Only the fixture derives pins locally.

Choose a new directory under an existing trusted parent outside the checkout
and both reports. Exit 0 exports only `candidate.py` (identical to
`risk-example/app/web/audio.py`) and `review.json` (the two hashes and diff).
The guard stays in the upgraded checkout. Exit 1 withholds the export on
invalid evidence, partial upgrades, changed service identity or an occupied
destination. Invalid arguments exit 2. Unlike the standalone `--inverse`
preview, this command always checks upgrade evidence. Neither command
executes tests or authorizes removal.

### Compare isolated checks before removing the guard

Keep the upgraded checkout, both reports, advisory snapshot, reviewed rule,
cleanup scope and inverse export immutable. Authenticate these inputs and
the isolated runner independently. Run the same normal suite and retained
safety regression on two upgraded copies. The first retains the guard.
The second substitutes only the exact restored module from the export.

```python
from pathlib import Path
from scripts.protection_cleanup_checks import compare_results

base = Path("risk-example")
recommendation = compare_results(
    base / "upgraded", source="web/audio.py", rule_path=base / "rule.json",
    prior_report=base / "report", current_report=base / "current",
    snapshot=base / "updated.json", scope=base / "cleanup.json",
    candidate_dir=base / "inverse", revision=upgraded_commit_sha,
    environment_sha256=upgraded_environment_pin, suite_sha256=suite_pin,
    tests=test_count, regression_sha256=retained_regression_pin,
    before_suite=protected_suite, before_regression=protected_regression,
    after_suite=restored_suite, after_regression=restored_regression,
)
```

Use the four independently authenticated result pairs described above.
For removal, `original_sha256` identifies the guarded module and
`candidate_sha256` identifies its exact restoration. Bind `review_sha256`
to the inverse review bytes and `scope_sha256` to the exact cleanup JSON.
The host must attest that the retained test covers the affected behavior
on the upgraded environment. Both suites must pass without skips.
Both regression results must be `passed` with a null reason.

The [comparison](../scripts/protection_cleanup_checks.py) rechecks every
reviewed installation against both reports and recomputes both isolated
snapshots. Missing results, partial upgrades or changed evidence raise
`ValueError`. Only `recommend_owner_review` can be returned. The guard stays
in place until a separate owner decision and removal process.

The [offline rehearsal](../tests/test_protection_cleanup_checks.py) uses
fixed authored functions and a local double for the upgraded dependency.
It never imports or executes the scanned or exported module.

### Link the removal review to the original owner packet

Keep the exact forward packet bytes and an independently authenticated
SHA-256 pin. Archive the original selection JSON and all four forward
result files with it. Keep the prior CI report available. The host must
authenticate the history and retain the same normal suite and safety
regression across the upgrade. The upgraded checkout must have a different
commit SHA from the original checkout because the dependency locks and
protected source have changed. For example, check that a 4097-byte clip
returns no preview even when rejection moves into the fixed dependency.

Pass the same trusted arguments as the inverse comparison above in
`inverse_inputs`, including the upgraded root and four fresh result pairs.
The archived inputs below are bytes. The keys in `forward_results` match
the four names in the original packet's `results_sha256`.

```python
from scripts.protection_cleanup_review import owner_packet

removal = owner_packet(
    **inverse_inputs,
    forward_packet=archived_packet_bytes, forward_sha256=authenticated_packet_pin,
    forward_scope=original_scope_bytes,
    forward_results=dict(before_suite=original_suite_bytes,
                         before_regression=original_regression_bytes,
                         after_suite=guarded_suite_bytes,
                         after_regression=guarded_regression_bytes),
)
```

The [review helper](../scripts/protection_cleanup_review.py) checks the
archived fingerprints, original diff, selected service and rule against
the inverse export and both reports. It relies on the authenticated
historical packet for the old checkout snapshots. It recomputes both
upgraded snapshots and checks every reviewed installation. Missing or
changed evidence raises `ValueError`.

The `depreach.protection-cleanup-review.v1` packet identifies the original
project by number and lists the affected and fixed package references for
each copy. Its original digest identifies the guarded file and its candidate
digest identifies the restoration. Approval remains outstanding. This
recommendation neither removes the guard nor establishes deployment.

Run the isolated comparison and [two-service rehearsal](../tests/test_protection_cleanup_review.py) together.

```bash
python -B -m pytest -p no:cacheprovider -q tests/test_protection_cleanup_checks.py tests/test_protection_cleanup_review.py
```

#### Print the removal packet in offline CI

Run the trusted module outside the scanned checkout. Set `HISTORY` to the
archive of the original review and `CHECKS` to the upgraded runner's evidence
directory. Supply the original packet SHA-256 and the new manifest SHA-256
independently from authenticated records. Keep every input immutable.

The upgraded manifest contains exactly the five forward manifest fields
(`revision`, `environment_sha256`, `suite_sha256`, `tests`, `regression_sha256`)
plus `results_sha256`. That object maps `before_suite`, `before_regression`,
`after_suite` and `after_regression` to the lowercase SHA-256 digests of
the corresponding upgraded result files. The original packet binds the
archived selection and four archived results. Preserve exact file bytes,
including any trailing newline. The manifest, original packet, original
selection and eight results must be distinct regular UTF-8 JSON files of
at most 8192 bytes each, outside the upgraded checkout, both reports and
inverse export. Choose paths explicitly through arguments.

```bash
python -B -m scripts.protection_cleanup_review risk-example/upgraded \
  --source web/audio.py --rule risk-example/rule.json \
  --prior-report risk-example/report --current-report risk-example/current \
  --snapshot risk-example/updated.json --scope risk-example/cleanup.json \
  --candidate-dir risk-example/inverse \
  --forward-packet "$HISTORY/packet.json" --forward-sha256 "$FORWARD_SHA256" \
  --forward-scope "$HISTORY/scope.json" \
  --forward-before-suite "$HISTORY/before_suite.json" \
  --forward-before-regression "$HISTORY/before_regression.json" \
  --forward-after-suite "$HISTORY/after_suite.json" \
  --forward-after-regression "$HISTORY/after_regression.json" \
  --manifest "$CHECKS/manifest.json" --manifest-sha256 "$MANIFEST_SHA256" \
  --before-suite "$CHECKS/before_suite.json" --before-regression "$CHECKS/before_regression.json" \
  --after-suite "$CHECKS/after_suite.json" --after-regression "$CHECKS/after_regression.json"
```

Exit 0 prints one JSON removal review packet with approval outstanding.
Invalid evidence exits 1 and invalid arguments exit 2. Both failures
leave standard output empty and emit a generic diagnostic on standard
error. The command writes no files and grants no removal authority.

### Verify a fresh offline scan of the restored candidate

Before owner review, the trusted host must create a separate immutable
copy of the tested upgraded tree, substituting only the verified inverse
`candidate.py` at the selected source path. Keep the guard in the working
checkout. Scan the entire restored copy into a new directory outside all
input trees, using a current, independently authenticated advisory snapshot.

```bash
python -B -m scripts.ci risk-example/restored --offline --require-complete --fail-on any \
  --advisories risk-example/updated.json -o risk-example/rescan
```

The host assigns a fresh single-use run ID (1–128 ASCII letters, digits,
underscores or hyphens) before scanning. Authenticate the runner, its
successful exit, inputs and fresh output together. Inventory reports for
the guarded and restored source can be byte-identical. An inventory hash
alone cannot establish which source was scanned or when. Never attest a
copied report. The host enforces run uniqueness and prevents replay.

Pin the exact bytes of a strict UTF-8 JSON receipt of at most 8192 bytes
independently. Supply exactly these fields.

- `run_id` matches the expected invocation ID.
- `scanned_on` is today's UTC date in YYYY-MM-DD format.
- `packet_sha256` covers the exact pending removal packet bytes.
- `snapshot_sha256` covers the full restored tree using the isolated runner's
  snapshot format and must match the tested after snapshot.
- `summary_sha256` covers the new scan's `summary.json` bytes.

Pass the same trusted arguments used to produce the pending packet in
`review_inputs`, including the protected checkout, archived forward evidence
and upgraded result pairs. The [reader](../scripts/protection_rescan.py)
revalidates that packet, the tested snapshots and every upgraded
installation. The advisory must still identify the old vulnerable version
and leave each fixed version clear.

```python
from scripts.protection_rescan import eligible

ready_for_owner_review = eligible(
    review_inputs=review_inputs, packet=removal_packet_bytes,
    candidate_root=base / "restored", report=base / "rescan",
    advisories=base / "updated.json", run_id=expected_run_id,
    receipt=authenticated_receipt_bytes, receipt_sha256=receipt_pin,
)
```

Only `True` permits presenting the evidence for owner review. The reader
does not run the scanner, apply changes, approve removal or establish
deployment. A failed or inconclusive check returns `False`.
The [offline rehearsal](../tests/test_protection_rescan.py) runs the CLI
on temporary authored copies.

#### Review the exact removal locally

The [local preview](../scripts/protection_cleanup_preview.py) takes the
same trusted keyword arguments as `eligible`. Keep them immutable and
restrict access to a reviewer authorized to see the source and its path.

```python
from scripts.protection_cleanup_preview import preview

local_review = preview(**rescan_inputs)
```

The function verifies the rescan itself and reconstructs the removal from
the protected module and reviewed rule. It checks the exact inverse export
and restored snapshot again before returning `diff`, `recommendation` and
`approval`. A failed check raises `ValueError` without returning a patch.
Keep the diff out of shared logs. Approval remains outstanding. The
function accepts no patch input and writes no files.

#### Request a local preview from the command line

Use all the arguments of the removal packet command above with
`python -B -m scripts.protection_cleanup_preview`. Add the options below
for the separate restored tree, rescan, advisory snapshot, saved removal
packet and authenticated run receipt. Supply the expected run ID and
independent SHA-256 pins from the trusted host. Keep each evidence file
outside both checkouts, all reports and the candidate export.

```bash
--candidate-root risk-example/restored --rescan-report risk-example/rescan \
--advisories risk-example/updated.json --advisories-sha256 "$ADVISORIES_SHA256" \
--packet "$CHECKS/removal.json" --packet-sha256 "$PACKET_SHA256" \
--receipt "$CHECKS/rescan.json" --receipt-sha256 "$RECEIPT_SHA256" --run-id "$RUN_ID"
```

By default exit 0 prints only the recommendation and outstanding approval
as JSON. Append `--show-diff` once for a trusted local reviewer to receive
only the exact UTF-8 diff on standard output. Do not send that output to
shared CI logs. Invalid evidence exits 1 and invalid arguments exit 2
with empty standard output and a generic diagnostic. No mode applies the
change, grants approval or writes an output file.

### Pending review handoff

Append `--handoff` once to the offline cleanup preview command to print
the verified handoff as JSON. It requires the same evidence and pins.
Combining it with `--show-diff` is an argument error.

Call `scripts.protection_handoff.handoff(**inputs)` with the same trusted
inputs as the local preview. It rechecks eligibility and returns the
forward and cleanup packet hashes, current report and scope hashes,
project numbers, rescan run ID, UTC date, summary and snapshot hashes,
and review deadline. Use opaque run IDs. No paths, source or diff are
included. Owner approval and merge remain pending. A rejected request
raises `ValueError`. Revalidate before review because a saved summary
cannot establish that the evidence is still current.

### Reproduce the offline lifecycle

From the checkout root with the development environment active, run
`python -B -m tests.test_protection_lifecycle`. The example creates two
disposable services, replays a recorded `limit_bytes` choice, holds
cleanup while one installation remains affected, then checks the exact
inverse after both upgrades. It runs the retained normal and oversized
input checks on authored doubles and scans the restored copy offline.
It never imports or executes the scanned application.

The example generates its own pins to simulate host authentication.
Real reviewers need independently authenticated evidence. While no fix
is available, the guard covers only the modeled input and risk remains
open. A clean rescan does not prove runtime safety or authorize removal.
Owner approval and merge are separate steps.
