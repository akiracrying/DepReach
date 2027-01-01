# Observe one GitLab draft independently

The [observer](../scripts/gitlab_observe.py) supplies the zero-argument
`observe` callback for the [single-attempt sender](GITLAB_WRITE.md).
Only the trusted host can authenticate a creation record. A matching GET
alone cannot establish who created the draft or which attempt created it.

## Bind the callback

```python
from scripts.gitlab_observe import observe_draft
from scripts.gitlab_write import request_once


def send(identity, *, ledger, instance, approved, current, write_connect,
         read_connect, authenticated_record):
    def observe():
        record = authenticated_record(approved)
        return observe_draft(instance=instance, approved=approved, creation=record,
                             current=current, connect=read_connect)

    return request_once(identity, ledger=ledger, instance=instance, approved=approved,
                        current=current, connect=write_connect, observe=observe)
```

Use this only after the sender's approval and verified absence checks.
The host supplies independent authenticated evidence for
`authenticated_record`. Correlate the reserved attempt with its exact
instance, numeric project, branches, base SHA, candidate SHA and approved
receipt digest. Return a [CreationRecord](../scripts/gitlab_ledger.py)
with the authenticated positive project-local IID, or return `None` if
that evidence is unavailable. Never derive it from POST or GET response
data, a branch match or a user-supplied IID.

Use separate dedicated preconnected clients. Follow the [read transport
requirements](GITLAB_READ.md) for verified TLS, endpoint, read authority,
timeouts, total deadline and disabled retries, redirects and logging.
Each `current()` must authenticate the original operator, check current
permissions for the operation and supply fresh approved refs. The observer
checks before connecting, before sending and after closing the connection.

For project 42 and IID 7 the only observation request is
`GET /api/v4/projects/42/merge_requests/7`. The observer requires a single
HTTP/1.1 200 JSON object with bounded headers, explicit length up to 1 MiB
and EOF. It verifies the open draft, IID, projects, branches and candidate
tip. The result contains the original record and only the draft fields
needed for confirmation. The sender separately checks the POST IID.

Failure or uncertainty returns `None`. Preserve the pending reservation
and reconcile independently. The observer performs no writes, loads no
credentials and has no CLI.

## Correlate a merge request open event

The [creation adapter](../scripts/gitlab_creation_event.py) can supply
`authenticated_record`. The host must authenticate the exact event bytes
and their GitLab instance before calling it. Separately authenticate the
complete set of audit correlations for the current pending reservation.
The adapter performs no webhook authentication, ledger writes or network I/O.

```python
from scripts.gitlab_creation_event import creation_record


def authenticated_record(approved):
    return creation_record(
        instance=authenticated_instance, approved=approved, actor_id=expected_actor_id,
        attempt_id=reserved_attempt_id, now=current_unix_seconds(),
        event=authenticated_event_bytes, correlations=verified_audit_matches,
    )
```

Supply a tuple containing exactly one `ReservationAudit`. The audit must
independently link the reserved attempt to the event's SHA-256 over the
original bytes, creating actor ID, project-local IID and full `DraftApproval`.
The approval binds the instance, project, branches, base and candidate
commits and approved receipt digest. Use a unique host attempt ID of 1–128
ASCII letters, digits, underscores or hyphens. The host supplies the
reservation and expiry times in whole Unix seconds and a trusted clock.
Never construct proof by copying the incoming payload or sender response.
If the audit cannot establish that link, supply no matches.

This profile accepts a UTF-8 merge request event up to 1 MiB with
`object_attributes.action` equal to `open`, state `opened` and `draft` true.
It checks the project and both branch projects, branches, IID, user and
author IDs and `object_attributes.last_commit.id`. The nested
`object_attributes.source` and `object_attributes.target` objects are optional.
Each supplied object must contain an integer `id` matching the approved
project, even when both branch project IDs already match. Creation must fall
between reservation and observation, before expiry. Use UTC timestamps
such as `2025-01-01 00:00:00 UTC` or `2025-01-01T00:00:00Z`. When present,
the update time must equal creation time. Edited, ambiguous or stale
events return `None`. Retain the pending reservation for reconciliation.
A matching record still requires independent observation and the sender's
existing checks.

## Offline verification

```sh
python -B -m pytest -p no:cacheprovider tests/test_gitlab_observe.py tests/test_gitlab_creation_event.py -q -rs
```

The tests use authored TLS doubles and a temporary ledger. They exercise
the full sender replay, including a different independently observed IID,
without contacting GitLab.
