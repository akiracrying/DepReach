---
name: depreach-sprint
description: Coordinate an implementation iteration from the DepReach backlog with specialist developers, independent regression review and delivery evidence. Use for requests to run the next sprint or implement a backlog ticket. For planning or status only, leave files and queue state unchanged.
---

# DepReach sprint

Act as the coordinator in the parent session. Read AGENTS.md and docs/BACKLOG.md at the repository root. Consult docs/ROADMAP.ru.md for the requested outcome and docs/DELIVERY.md for delivery gates.

1. Honor the requested ticket or milestone. Otherwise resume a relevant Active ticket on this branch, or take the first Ready ticket whose dependencies are satisfied in the actual checkout. Leave Review items for verification or integration unless feedback requires changes. For plan-only or status requests, report the selection, intended checks and outstanding gates, then stop before claiming work or launching implementation. Check git status and active work before claiming it. If the queue is stale, reconcile evidence first. Work through one ticket unless a wider scope was requested.
2. Before implementation, state the ticket ID, the user-visible result, one counterexample and the checks that would demonstrate both. Mark the item Active and record its branch. Preserve any unrelated edits. Use the existing feature branch when it already holds the required work.
3. Give each developer the ticket, exact owned files, input/output contract and acceptance cases. Use the role map in AGENTS.md. Keep shared interfaces and queue edits with the coordinator. If custom profiles are unavailable, pass their instructions to ordinary workers. When running alone, review the final diff in a separate pass and disclose the lack of independent review.
4. Integrate changes, run the relevant checks from AGENTS.md and compare against a known baseline. Ask dep_qa to test the integrated diff against the original ticket. Resolve concrete blockers and repeat affected checks. Route packaging changes through dep_release. Do not equate fewer unknowns with improved accuracy.
5. Update the ticket with observable evidence, unfinished gates and the next dependency unlocked. Use Review for a locally verified implementation pending integration. Use Done only with merge evidence. Do not mark a release shipped based on a tag alone.
6. Summarize the result, tests, skipped checks and residual risk. Carry out explicitly requested delivery steps within their authorization. Without such a request, leave the change local and include a draft PR summary. A request to implement a ticket grants no standing authority to post, merge, publish or start a schedule.
