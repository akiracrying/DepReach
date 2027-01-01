# Conditional Spring MVC handlers

Use `scripts.spring_entries.discover(path, jars, catalog, output)` with
the Maven inventory, approved JAR directory, JVM catalog and report
directory as Python paths. The reader validates the classpath, then
examines classes in the approved application JAR only.

A candidate requires a direct runtime-visible Spring `@RestController`
and a direct method `@GetMapping`. The output retains the exact class
digest, JVM owner, name, descriptor and annotation type. Route strings
are omitted. The reader excludes library methods, constructors, private,
static, native, bridge, abstract and visibly generated methods.
Duplicate class or method identities invalidate the capture.

Discovery does not establish Spring registration, external exposure,
runtime reachability or exploitability. Missing candidates are inconclusive.
