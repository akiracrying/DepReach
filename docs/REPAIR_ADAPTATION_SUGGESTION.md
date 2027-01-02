# Optional rename suggestions

`scripts.repair_adaptation_suggestion.request` is a local, read-only
operation. It returns no payload by default. No provider is contacted.
Only pass `opt_in=True` after obtaining permission to disclose the package
version pair and exact wrapper and old method names.

Supply the original `root`, saved CI `run`, proposed requirements file
`upgraded`, `revision`, `project_id`, `attempt_id`, trusted `permission`
JSON bytes and an independently authenticated `permission_sha256`.
The host must check its current approval catalog before issuing a grant.
The grant uses schema `depreach.rename-permission.v1` with those project,
attempt and revision values, `approved_rule_available` false, `share_symbols`
true, and exactly these additional keys:

- `summary_sha256`, `verification_sha256`, `proposal_sha256`, `baseline_sha256`,
  `failed_sha256` and `source_sha256` as in the [failure evidence](REPAIR_ADAPTATION.md)
- `file`, `module`, `wrapper`, `old`, `purl` and `target_purl`

The request carries the grant fingerprint and fixed problem labels. It
omits project identifiers, paths, source, logs and commands. The failed
upgrade does not establish that a rename would fix the problem.

## Recorded response

Pin the exact output of `encode_request(request(**inputs))` including
the final LF. The offline response is a JSON object with exactly three
fields. Use `schema` = `depreach.rename-suggestion.v1`, `request_sha256` and
`new` (one distinct ASCII Python identifier of at most 96 characters).
Call `review(inputs=inputs, request_sha256=..., suggestion=...,
suggestion_sha256=...)` with the original inputs, recorded bytes and
host pins. Any accepted suggestion remains pending independent review.
A fingerprint establishes identity only. No suggestion enters the rule
catalog or authorizes staging.

## Local inspection

Only a trusted reviewer may request `local_diff(allow_local_diff=True,
**evidence)` using the same arguments as `review`. This extra permission
is separate from request opt-in. The restricted Python rewrite must
identify exactly one direct call. Unsupported text or changed inputs
withhold the diff. Keep source context out of shared logs. The operation
writes nothing and leaves the original diagnosis unchanged.

## Independent approval comparison

If a reviewer later approves a rule, call `compare_approval(approval=...,
**evidence)`. Supply the separately authenticated [selection inputs](REPAIR_ADAPTATION_SELECTION.md)
as `approval`. Keep the initial permission and the later approved failure
receipt distinct. The exact attempt, original evidence, symbols and edited
bytes must match. A match only directs the operator to rerun normal
selection. It neither creates approval nor grants write permission.

## Offline operator walkthrough

From the checkout root in the development environment, run

```sh
python -B -m pytest -p no:cacheprovider -q tests/test_repair_adaptation_suggestion_cli.py
python -B -m scripts.repair_adaptation_suggestion_cli --help
```

The example simulates host permission, a recorded model response and a
later independent catalog approval. It executes no target or provider.
The CLI reads local files only. Each mode requires `--opt-in` and the
following common arguments, with independently trusted pins.

```sh
python -B -m scripts.repair_adaptation_suggestion_cli request --opt-in \
  --root original --run saved-ci --upgraded proposed-requirements.txt \
  --revision "$REVISION" --project-id demo --attempt-id trial-1 \
  --permission permission.json --permission-sha256 "$PERMISSION_SHA256"
```

- `request` prints only the minimal request. Record the SHA-256 of stdout.
- Replace `request` with `review` and add `--request-sha256`, `--suggestion`
  and `--suggestion-sha256` for the recorded response. Append `--show-diff`
  only for a trusted local reviewer.
- Replace `review` with `match`, omit the diff flag and add `--failure`,
  `--failure-sha256`, `--catalog`, `--catalog-sha256` and ordered `--recipe`
  paths from the independent approval process.

An invalid argument exits 2. Invalid evidence exits 1. Both leave stdout
empty. No mode issues approval or writes a candidate.
