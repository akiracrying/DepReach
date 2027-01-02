# Inspect a first GitLab scan locally

From the repository with DepReach installed, save a trusted export of the pipeline jobs as
`jobs.json` (UTF-8 JSON array, up to 500 jobs and 2 MiB). Include all pages and retries.
Each job needs a positive integer id, name, status, boolean allow_failure and a pipeline
object with integer project_id and id plus the full lowercase commit sha. If supplied,
commit.id must match. Use the actual numeric job ID of the depreach-sca attempt.
For example, replace these synthetic identifiers with independently verified values.

```sh
python -m scripts.gitlab_first_run jobs.json --project 7 --pipeline 11 --revision aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --scan-job 23
```

This shows job state only. For scanner evidence, place the complete extracted report
(summary.json and referenced files) in .depreach-ci/23. Replace DIGEST with the
64 lowercase hex characters of the summary SHA-256 from an independent trusted record
for that attempt. Request the exact publish job name to compare outcomes.

```sh
python -m scripts.gitlab_first_run jobs.json --project 7 --pipeline 11 --revision aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --scan-job 23 --publish-job release --artifact .depreach-ci/23 --summary-sha256 DIGEST --json
```

The offline controls use a Critical threshold. A clean npm lock returns scanner_exit 0
and zero Critical instances. The affected lock returns 1 with two Critical copies.
Both have complete_for_inputs coverage. An incomplete Python inventory with
--require-complete returns 3. Resolve the inventory gaps and rerun before relying on it.

Inspection exits 0 for an interpreted observation (even a failed scan), 2 for argument
errors and 4 for invalid evidence or a refused artifact join. Never use it as a release gate.
Verify export completeness, job provenance, merged rules, mandatory needs, scanner exit
propagation and actual publication independently in GitLab and the destination registry.
A successful publish job alone proves neither dependency ordering nor release approval.

Run `python -m pytest -q tests/test_gitlab_first_run.py` offline. Five synthetic scenarios
(clean, Critical, retry, missing scan and conflicting publish) yielded zero incorrect
decisions and one withheld artifact join for the missing scan. Report bytes were unchanged.
