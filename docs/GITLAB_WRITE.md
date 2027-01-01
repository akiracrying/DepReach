# Single-attempt GitLab draft creation

The optional [write transport](../scripts/gitlab_write.py) binds the existing
[creation protocol](../scripts/gitlab_create.py) to one host-authenticated
HTTPS connection. It has no CLI, credential loading or CI activation.

## Trusted host integration

```python
from functools import partial
from scripts.gitlab_write import request_once


def bind_attempt(ledger, instance, approved, current, connect, observe):
    return partial(
        request_once, ledger=ledger, instance=instance, approved=approved,
        current=current, connect=connect, observe=observe,
    )
```

Pass the bound callback to the host's draft workflow alongside the
[read-only lookup](GITLAB_READ.md). Proceed only after verified absence,
independent approval and all required checks. Use the same protected
`DraftLedger` per instance and numeric project across restarts. The callback
takes the approved tuple of base SHA, candidate SHA and receipt SHA-256.
Keep project, branches, instance and approval bound to that identity.

- Supply a trusted `DraftApproval`. Each `current()` must independently
  authenticate the original operator, verify live write permission and
  approval, and return fresh `CurrentRefs` for both branches or `None`.
  Checks include the interval after connecting and before sending.
  They cannot make a remote branch check and POST atomic.
- `connect()` supplies a dedicated, preconnected, authenticated
  `http.client.HTTPSConnection` under the same TLS and endpoint constraints
  as the read transport. Use narrowly scoped creation authority. The host
  verifies the peer and may add only authentication headers. Disable proxies,
  retries, redirects, debug output and secret-bearing logging or audit hooks.
  Require a positive socket timeout of at most 60 seconds and enforce an
  overall deadline independently. The transport closes the connection.
- `observe()` receives no response data. Independently correlate the reserved
  attempt with authenticated creation evidence and a matching current draft.
  Return a `(CreationRecord, row)` pair or `None`. Never manufacture either
  from the POST response or infer creation from a branch match alone.

The only request is a JSON POST to
`/api/v4/projects/{numeric_id}/merge_requests` with the approved branches,
fixed draft title and optional fixed review description from the creation
protocol. The raw HTTP/1.1 response requires status 201, at most 64 headers
within 16 KiB, an explicit body length of at most 1 MiB and EOF.
`decode_creation` checks the body before independent confirmation.

`True` means the ledger confirmed the identity, possibly on an earlier call.
`None` means unknown. A timeout, malformed reply, missing confirmation or
loss of authorization after reservation leaves the reservation in place.
Stop and reconcile independently. Never reset a pending entry or use a
new identity to repeat the write.

## Deliver an already staged hashed Python pin

Use the opt-in [SCA host API](../scripts/gitlab_sca.py) to combine the
verified list lookup, reserved draft POST and [independent observation](GITLAB_OBSERVE.md).

```python
from scripts.gitlab_sca import request_hashed_pin_draft_https


def deliver(report, root, candidate, revision, candidate_revision, delta,
            approval, delivery, instance, ledger, current, read_connect,
            write_connect, authenticated_record):
    return request_hashed_pin_draft_https(
        report, root=root, candidate=candidate, revision=revision,
        candidate_revision=candidate_revision, delta=delta,
        approval=approval, delivery=delivery, instance=instance, ledger=ledger,
        current=current, read_connect=read_connect, write_connect=write_connect,
        authenticated_record=authenticated_record,
    )
```

Call directly after the host stages and independently approves the change.
This entry point owns the lookup and a single reservation through the
existing sender. Never wrap it in another ledger request or send callback.
The callback-based `request_hashed_pin_draft` remains available.

- Supply absolute paths to the immutable report and both authenticated
  exports, their exact revisions and a trusted complete `HostDelta`.
  Protect the original advisory and release data, wheelhouse, hashes and
  checker evidence. Keep the durable ledger outside those inputs.
- `approval()` must refresh the independent `HashedPinApproval` or return
  `None`. Supply a separate `DraftApproval` as `delivery`. Bind `current()`
  to the original live grant and approved refs. Reject revoked or replaced
  authority even if a new grant has the same permissions. Keep the exports
  and refs stable throughout delivery. Local checks cannot lock remote refs.
- Provide fresh dedicated TLS clients for each call. `read_connect()` serves
  the list and the independent GET by IID. `write_connect()` serves only
  the reserved POST with the fixed hashed-wheel checklist. The sender
  rechecks proof and live scope after opening that connection.
- After a valid creation reply, `authenticated_record(delivery)` must return
  a separately authenticated creation record for this exact attempt.
  An unavailable observation leaves the outcome unknown. Never build this
  record from the POST body or infer it from the list.

Only `confirmed` establishes a newly confirmed delivery. `existing` suppresses
creation on a prior confirmation or matching draft. `refused` indicates a
failed prerequisite. Treat `unknown` as unresolved and reconcile before
taking any action. None of these outcomes grants merge approval.

## Offline verification

```sh
python -B -m pytest -p no:cacheprovider tests/test_gitlab_write.py tests/test_gitlab_transport.py -q -rs
```

The tests use a temporary SQLite ledger, a standard HTTP request encoder
and in-memory TLS doubles. They make no live requests. The staged example uses
authored wheels and a simulated prior checker process. It runs the actual
offline evidence checks, ledger and HTTP transports against fake wire data.
