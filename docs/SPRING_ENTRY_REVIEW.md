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
