# Conditional .NET method review

Use an explicitly selected application method to ask whether a modeled
IL path reaches a reviewed library method if that application method runs.
This does not discover routes or establish registration, runtime reachability
or exploitability. The executable entry analysis remains independent.

Only methods represented in the validated IL capture are eligible.
The capture supports a limited set of signatures. An absent controller,
unmodeled signature, missing body, unsupported IL or exceeded traversal
limit cannot supply a negative conclusion. The API rejects invalid
selections. Dynamic dispatch can leave gaps even with a witness.

`scripts.dotnet_entry_review.review` takes the original assets, capture,
catalog and report directory paths. Supply the trusted CI project, all
original findings, the selected fingerprint as `finding_id`, the exact
`component_ref` and the application method `pin`. It replays the original
PE entry evidence and checks the dependency path for the selected target.
A second installation of the same version under a different framework or
runtime cannot substitute for that reference.
