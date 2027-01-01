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
