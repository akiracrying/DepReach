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
The host supplies an independent authenticated event or audit source for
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

## Offline verification

```sh
python -B -m pytest -p no:cacheprovider tests/test_gitlab_observe.py -q -rs
```

The tests use authored TLS doubles and a temporary ledger. They exercise
the full sender replay, including a different independently observed IID,
without contacting GitLab.
