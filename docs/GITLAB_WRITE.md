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

## Offline verification

```sh
python -B -m pytest -p no:cacheprovider tests/test_gitlab_write.py -q -rs
```

The tests use a temporary SQLite ledger, a standard HTTP request encoder
and in-memory TLS doubles. They make no live requests.
