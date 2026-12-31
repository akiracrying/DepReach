# Read one GitLab draft from a trusted host

The optional [read transport](../scripts/gitlab_read.py) asks the existing
[lookup](../scripts/gitlab_lookup.py) to classify a single, complete response.
It has no CLI, credential discovery, ledger, draft creation or retry path.
No existing CI job or lookup changes unless a host explicitly uses this API.

## Host API

```python
from scripts.gitlab_read import LookupScope, lookup_draft


def inspect_draft(connect, current):
    expected = LookupScope(
        instance="gitlab.example",
        project_id=42,
        source_branch="fix/demo",
        target_branch="main",
        candidate_sha="a" * 40,
    )
    return lookup_draft(expected, connect=connect, current=current)
```

These example pins are synthetic. Supply independently trusted values for
each attempt. The host must provide both callbacks. Neither callback accepts
arguments.

- `current()` returns a fresh `LookupScope` only while the caller has read
  permission and the instance, numeric project, source and target branches,
  and candidate SHA match the approved scope. Return `None` if unavailable.
  Check the authenticated project identity and both live refs independently.
  Returning the original tuple without a fresh check defeats this requirement.
  The transport checks before connecting, before sending and after reading a
  final page. These observations cannot establish atomicity across the GET.
- `connect()` returns a fresh, already connected, authenticated
  `http.client.HTTPSConnection` dedicated to this call. The host owns the TLS
  trust roots, verified peer, read-only authentication and exact instance.
  Use an authenticated socket or a trusted client subclass that adds only
  authentication headers to the request. Preserve the method, authority,
  request target and response bytes. No tunneling, redirects, retries, debug
  output, shared sockets or request logging. Protect any host audit hooks.
  The client is closed after the attempt.
- Use a lowercase DNS hostname with an optional port (default 443). Require
  certificate and hostname verification, matching TLS server name, HTTP/1.1
  or no negotiated ALPN and a positive socket timeout of at most 60 seconds.
  Enforce a separate total deadline in the host, including factory calls,
  authorization checks and slow reads. Provide an isolated trusted process.

The transport issues at most one bodyless `GET` to
`/api/v4/projects/42/merge_requests?scope=all&state=all&source_branch=fix%2Fdemo&page=1&per_page=100`
for this example. The path uses the numeric project ID. The source branch
is UTF-8 percent-encoded. The target branch and SHA are checked against the
returned rows. Adding narrower server filters could hide conflicts.

## Reading the result

| Value | Meaning |
| --- | --- |
| Positive integer | One matching open draft's project-local IID, including IID 1 |
| `False` | A verified empty list within the authenticated read scope |
| `None` | Unknown, including invalid scope, failure, ambiguity or incomplete evidence |

Use `result is False` for the empty case and `type(result) is int` for an IID.
Never interpret a falsey value as permission to write. A lookup cannot confirm
delivery or reconcile a reservation. The [GitLab handoff](GITLAB.md) still
requires its own authorization, ledger and independent observation.

## Restricted response profile

This transport reads the connected TLS stream directly after standard-library
request encoding. It requests identity encoding and connection close. It
requires a single HTTP/1.1 200 response, a status line up to 512 bytes, up
to 64 original header pairs in a 16 KiB wire block and a single canonical
Content-Length from 1 byte to 1 MiB. It checks for EOF after the exact body.
Header order, case and duplicates remain visible to the existing decoder.
Incomplete transfers, trailing bytes, malformed lines, redirects, trailers,
chunked or compressed bodies, byte ranges and duplicate fields are unsupported.

Only a complete first page with explicit `X-Page: 1` and an empty
`X-Next-Page` can establish a result. Conflicting totals, Link or cursor
pagination and advertised subsequent pages yield `None`. This intentionally
narrow profile cannot establish uniqueness across pages. Hosts that cannot
guarantee complete, fresh results for the exact filters must decline the
lookup. Compatibility with a particular live GitLab server is unverified.

## Offline checks

From the checkout with the development environment active, run
`python -B -m pytest -p no:cacheprovider -q tests/test_gitlab_read.py tests/test_gitlab_lookup.py`.
The [transport tests](../tests/test_gitlab_read.py) use the standard library
HTTP encoder with in-memory TLS socket doubles. No live service or credential
is required.
