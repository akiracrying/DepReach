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

## Offline operator command

Use a trusted, single-project CI report created with `--dotnet-il` and
`--dotnet-reviewed-targets`. Select the exact fingerprint and component
reference from the original finding. On the trusted host prepare a UTF-8
selection outside the inventory and report. For example, with approved
hashes and identifiers exported, select a captured controller method.

~~~bash
cat > "$WORK/selection.json" <<EOF
{
  "schema_version": 1,
  "fingerprint": "$FINGERPRINT",
  "component_ref": "$COMPONENT_REF",
  "entry": {
    "input_sha256": "$INPUT_SHA256", "il_sha256": "$IL_SHA256",
    "review_sha256": "$REVIEW_SHA256", "target": "net8.0/linux-x64",
    "assembly": "App, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null",
    "sha256": "$ASSEMBLY_SHA256", "mvid": "$MVID", "token": 100663298,
    "owner": "Demo.Controller", "name": "Handle", "signature": "instance Void(Int32)"
  }
}
EOF
sha256sum "$WORK/selection.json"
~~~

The three input hashes cover the original assets, IL capture and target
catalog bytes respectively. Use the application assembly digest and module
version ID from the trusted build. Supply the approved lowercase selection
digest independently to the offline job as `ENTRY_SHA256`.

~~~bash
python -m scripts.dotnet_entry_review "$WORK/inventory/project.assets.json" \
  --report "$WORK/out" --dotnet-il "$WORK/private-capture.json" \
  --dotnet-reviewed-targets "$WORK/review.json" \
  --dotnet-entry "$WORK/selection.json" "$ENTRY_SHA256"
~~~

The command accepts up to 16 KiB for the selection and 16 MiB each for
summary and findings. It checks the original findings bytes against the
trusted summary before review. No files are written. Exit 0 emits JSON
including gaps and one conditional status (`path_found`, `no_path_found`
or `unknown`). Exit 4 rejects invalid evidence and exit 2 indicates incorrect
arguments. Keep the output private because it contains assembly and method
identifiers.

## Offline corpus

Run `python -m scripts.evaluate_dotnet_entries` in the repository. The
version 1 corpus uses JSON only. It covers a transitive path, an unsupported
overload and unresolved virtual dispatch. A rejected overload counts as
unsupported only when the original control succeeds. The denominator
includes all three cases. Errors, unexpected abstentions and skips cause
exit 1. Expected uncertainty remains a separate outcome.

## Include one selected method in offline CI

Reuse the independently approved selection and digest for the exact build
and finding. Use a fresh output directory for the new scan.

~~~bash
depreach ci "$WORK/inventory" --offline --advisories "$WORK/db.json" \
  --dotnet-il "$WORK/private-capture.json" --dotnet-reviewed-targets "$WORK/review.json" \
  --dotnet-entry "$WORK/selection.json" "$ENTRY_SHA256" --fail-on any -o "$WORK/selected"
~~~

The optional top-level `dotnet_entry_review` in `summary.json` contains
the conditional path and its limitations. An invalid selection or stale
build pin produces `unknown` with `dotnet_entry_review_unavailable` and
no witness. Errors in the required IL capture remain scan errors.
The selection does not change Main evidence, findings, policy or exit
code. Without the option this field is absent.
