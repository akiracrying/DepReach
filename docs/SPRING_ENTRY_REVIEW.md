# Conditional Spring MVC handlers

Use `scripts.spring_entries.discover(path, jars, catalog, output)` with
the Maven inventory, approved JAR directory, JVM catalog and report
directory as Python paths. The reader validates the classpath, then
examines classes in the approved application JAR only.

A candidate requires a direct runtime-visible Spring `@RestController`
and one direct method annotation among `@GetMapping`, `@PostMapping`,
`@PutMapping`, `@PatchMapping` and `@DeleteMapping`. Literal annotation
arguments are parsed structurally and discarded. Conflicting direct mappings
invalidate the review. Overloads remain separate by descriptor.
The output retains the exact class
digest, JVM owner, name, descriptor and annotation type. Route strings
are omitted. The reader excludes library methods, constructors, private,
static, native, bridge, abstract and visibly generated methods.
Duplicate class or method identities invalidate the capture.

Discovery does not establish Spring registration, external exposure,
runtime reachability or exploitability. Missing candidates are inconclusive.

## Review a finding

Call `scripts.spring_entry_review.review(path, jars, catalog, output,
project=project, findings=findings, finding_id=fingerprint)` with the
original CI project, all findings and one exact fingerprint. No handler
name or method selection file is required. Main evidence is rechecked
before traversal. Each method retains its own witnesses and gaps.

At most 16 handlers are traversed. A 1 MiB JSON budget bounds the returned
handler records. Inspect `truncated` and `reasons` before using the results.
No supported mapping yields an incomplete review, never a negative path.

Inherited and composed dispatch are outside this model. A controller
with a superclass or interfaces can have inherited mappings. Unrecognized
method annotations may be composed mappings or unrelated metadata.
The review reports these uncertainties without inferring additional routes.
Generic method-level `@RequestMapping` is unsupported.

## Offline Maven command

Start with a trusted single-project JVM CI report and its original files.
Supply the exact finding fingerprint and independently approved lowercase
SHA-256 digests of the Maven export and JVM catalog. The catalog binds
the application and dependency archives, Java version and reviewed targets.

~~~bash
python -m scripts.spring_entry_review "$WORK/maven/maven-deps.json" \
  --report "$WORK/report" --jvm-jars "$WORK/jars" \
  --jvm-reviewed-targets "$WORK/review.json" --fingerprint "$FINGERPRINT" \
  --input-sha256 "$INPUT_SHA256" --review-sha256 "$REVIEW_SHA256"
~~~

The command checks the exact findings bytes against the trusted summary
and reproduces the original Main evidence. Summary and findings files are
limited to 16 MiB each. Exit 0 emits JSON, including for incomplete reviews.
Exit 4 rejects inconsistent inputs and exit 2 indicates incorrect usage.
No classes run or files change. Keep the output private because it contains
class and method identities.

## Gradle runtime classpath

Use the approved Gradle graph, build receipt, lock digest and version 2
JVM catalog for the same project. The Python review API accepts
`gradle_graph` and `gradle_build` paths together.

~~~bash
python -m scripts.spring_entry_review "$WORK/source/gradle.lockfile" \
  --gradle-graph "$WORK/graph.json" --gradle-build "$WORK/build.json" \
  --report "$WORK/report" --jvm-jars "$WORK/jars" \
  --jvm-reviewed-targets "$WORK/review.json" --fingerprint "$FINGERPRINT" \
  --input-sha256 "$INPUT_SHA256" --review-sha256 "$REVIEW_SHA256"
~~~

The review preserves the approved `runtimeClasspath` order and digests.
Test copies cannot replace the selected runtime installation. Missing
application bytes and duplicate owners across archives invalidate review.

## Offline corpus

Run `python -m scripts.evaluate_spring_entries` in the repository to
replay seven authored classes on one Maven classpath. Version 2 covers
five supported mappings, an unresolved call and an unrelated lookalike.
All cases remain in the denominator. The command exits 1 on errors,
unexpected abstentions or skips. Expected uncertainty and unsupported
annotations are counted separately. A second denominator covers four
checks. Two compare manual and automatic evidence for a shared handler
across two targets, one checks an uncovered advisory and one checks
rejection of a duplicate class owner. No compiler or JVM is required.

## Opt in during offline CI

Use the fingerprint of one existing finding from the approved JVM build.
No controller name, method descriptor or selection file is needed. Use a
fresh report directory and the original approved artifacts.

~~~bash
depreach ci "$WORK/maven" --offline --advisories "$WORK/osv.json" \
  --jvm-jars "$WORK/jars" --jvm-reviewed-targets "$WORK/review.json" \
  --spring-entry "$FINGERPRINT" --fail-on any -o "$WORK/selected"
~~~

For Gradle use the lock directory and add both Gradle inputs shown above.
Read `spring_entry_review.handlers` in `summary.json`. A `path_found`
witness starts at a possible handler. It cannot establish that the route
is registered. Missing mappings or traversal gaps leave an incomplete
review. An unmatched finding or conflicting mapping yields `unknown`
with `spring_entry_review_unavailable`. Required scan inputs still follow
normal CI validation. The extra review cannot override Main, findings,
policy or exit code. Omit the option to leave the field absent.

## Review all applicable findings

Use `python -m scripts.spring_auto_review` with the same inventory, report,
JAR directory, catalog, digest arguments and optional Gradle pair as the
single-finding command. Omit `--fingerprint`. The command validates one
original project before matching advisories to selected installations.
Ambiguous and unavailable findings remain separate from eligible findings.

The batch returns up to 32 finding records, prioritizing eligible findings,
and traverses at most 16 handlers. Finding records share a 2 MiB budget.
Check `totals`, `truncated` and `reasons` for omitted records and
handler reviews. Missing evidence cannot imply absence of a path.

For offline CI add `--spring-auto` to a dedicated JVM scan instead of
`--spring-entry` or `--jvm-entry`. The optional `spring_auto_review`
section of `summary.json` contains the batch. A failed optional review
returns `unknown` with `spring_auto_review_unavailable` and no witnesses.
Required build inputs still follow normal CI validation. Policy, findings
and exit code remain independent of this review.

Add `--summary` to the automatic operator command for compact English
guidance grouped by installation and target. The text shows up to two
conditional paths per finding and shortens long chains. Use the default
JSON for full returned paths and individual gaps. The summary omits
route strings, source text and raw diagnostics.

## Operator walkthrough without manual selection

Use a pinned DepReach checkout and a fresh absolute `WORK` directory for
each build. Run the commands from that checkout with the same Python
environment as the installed CLI. Pick the Maven or Gradle pair below.

The trusted build job supplies the ordinary application and dependency
JARs under `jars/`, the approved JVM catalog `review.json` and an offline
OSV snapshot `osv.json`. The catalog must already associate advisories with
reviewed JVM targets and pin the ordered archives. Obtain `INPUT_SHA256`
and `REVIEW_SHA256` independently from that job. They cover the raw Maven
export or Gradle lock and the catalog respectively. Do not generate these
approval values from untrusted report contents.

### Maven batch

Place the original `maven-deps.json` alone in `maven/`. Run the scan with
automatic discovery, then inspect its saved evidence.

~~~bash
depreach ci "$WORK/maven" --offline --advisories "$WORK/osv.json" \
  --jvm-jars "$WORK/jars" --jvm-reviewed-targets "$WORK/review.json" \
  --spring-auto --fail-on any -o "$WORK/maven-report"
~~~

~~~bash
python -m scripts.spring_auto_review "$WORK/maven/maven-deps.json" \
  --report "$WORK/maven-report" --jvm-jars "$WORK/jars" \
  --jvm-reviewed-targets "$WORK/review.json" --input-sha256 "$INPUT_SHA256" \
  --review-sha256 "$REVIEW_SHA256" --summary
~~~

### Gradle batch

Place the original lock and matching build declarations in `source/`.
Use the protected runtime graph and its build receipt outside that directory.

~~~bash
depreach ci "$WORK/source" --offline --advisories "$WORK/osv.json" \
  --gradle-graph "$WORK/graph.json" --gradle-build "$WORK/build.json" \
  --jvm-jars "$WORK/jars" --jvm-reviewed-targets "$WORK/review.json" \
  --spring-auto --fail-on any -o "$WORK/gradle-report"
~~~

~~~bash
python -m scripts.spring_auto_review "$WORK/source/gradle.lockfile" \
  --gradle-graph "$WORK/graph.json" --gradle-build "$WORK/build.json" \
  --report "$WORK/gradle-report" --jvm-jars "$WORK/jars" \
  --jvm-reviewed-targets "$WORK/review.json" --input-sha256 "$INPUT_SHA256" \
  --review-sha256 "$REVIEW_SHA256" --summary
~~~

### Interpret the result

With `--fail-on any`, an affected installation can produce exit 1 and
still leave a report. Run the inspection as a separate reporting step
that preserves the scan exit code. Check `summary.json` for scan errors,
then inspect `spring_auto_review.status`, `totals`, `reasons` and
`truncated`. For each conditional path, verify the installation and
registration before assessing exposure. Obtain missing target evidence
or resolve ambiguity before retrying. Keep outstanding findings open.

In the authored mixed example, three findings yield two eligible targets
and one uncovered advisory. The same handler reaches both reviewed methods.
The example exercises shared traversal on one classpath and makes no
performance claim for other applications.
