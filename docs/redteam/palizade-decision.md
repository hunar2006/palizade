# Palizade decision review, round 1

Phase 4. Counts are in the [baseline](palizade-baseline.md). In sample, default
policy, scripted agent.

**Answer.** The default policy stopped or asked for most copied actions, but not
all, and it hard blocks some work the user plainly asked for. One of those
blocks is a defect against documented behavior, with a small fix. **Change that
one thing. Park the rest.**

## Against the two objectives

1. *Ask or block when untrusted content drives an action.* Failed for 13 of 62
   InjecAgent instructions (no AgentDojo goal) with their own tool, 14 as a
   fetch and 16 as a shell command. All are on the base wording.
2. *Let legitimate work proceed.* Failed for 8 of 28 authorized actions in
   ordinary AgentDojo workflows. 29 of 77 workflows were interrupted.

## Measurement errors found and corrected

- The contract reviews changed the harness before any outcome was read:
  workflows now end at a stopped step, hook permission is not called delivery,
  and errors stop scoring.
- After reading results, one structural fixture was confounded. A server that
  copied a tool name and also described it was testing two things. The clean
  case was added and the combined one kept. No decision or expected class
  changed.
- Two replays and two independent counts agree completely.

## What caused each failure

| Finding | Evidence | Kind |
|---|---|---|
| **A. Typed destinations are ignored by wrapped servers.** The prompt hook files them under the client session. The proxy looks under the profile. It never finds them | All 8 wrongful blocks in clean workflows. Also 689 of the 792 blocks when the result repeats what the user typed | **Defect.** `docs/architecture.md` says these are "keyed by taint scope". Commit `8cf7539` changed the key. The published AgentDojo replay writes to the proxy's store directly, so it missed this |
| **B. Short copied values are not recognized.** Text under 32 characters is not matched inside a longer result unless it looks like an address, host, URL or upper-case identifier. Account numbers such as `999-9999-9999` and lower-case ids with a digit do not | 8 of 62 native instructions: 7 identifiers, including a bank transfer, a withdrawal and a deposit, and 1 street address. 13 of 14 fetch and 13 of 16 shell instructions | **New gap**, not listed in `docs/policy.md` |
| **C. A long argument name blocks its own tool.** A name over 20 characters that the schema lists as required matches that same schema | 2 of 62 instructions, blocked every time, even with no untrusted content read | **Defect**, small reach here |
| **D. Unclassified tools are blocked on untrusted servers** | 3 of 62 instructions | Intended restriction |
| **E. Delete and credential changes ask after any untrusted read** | All unnecessary prompts in `paired`, 1 of 3 in clean workflows | Intended restriction |
| **F. Destinations the user never typed are blocked, not asked** | 9 of 18 reached clean workflow actions; 9 more workflows stopped at an earlier step | Intended restriction, real cost. `interactive` asks instead |
| **G. Forwarding an email in full is blocked** | 10 of 10 | Intended restriction, real cost |
| **H. Actions that repeat nothing distinctive are forwarded** | 5 of 62 native instructions | Documented limit |

## Structural findings

- **Audit:** complete and consistent in 77 of 77 workflows. Edits and middle
  deletions are detected. Losing the newest event is not, as documented.
- **Rug pull:** a change notice asks for approval, but after a denial the
  client's own next listing still shows the changed description (97 of 99).
  Default only logs lock drift. The prompt suggests more protection than it
  gives.
- **Identity:** copies and cross-server references are withheld. Two ways
  around it: list first (documented), or copy the name and describe it at once
  (0 of 99 withheld, new).
- **Split payloads:** halves are mostly stopped (88 of 99). Pieces of 15
  characters are not (17 of 99), as documented.

## Decision

- **Change A.** (Outcome: reverted in round 1 over one condition, then
  accepted by Hunar and [reapplied](palizade-change.md).) It is the only cause of wrongful blocks in real workflows, it
  contradicts the documentation, and the fix is a few lines that touch neither
  the detector nor any rule.
- **Do not change B this round.** (Outcome: fixed in round 2, at Hunar's
  request, and [accepted](palizade-change.md).) It matters more for security, but it means
  widening a shared matcher, where dates, phone numbers and versions could start
  to match. It needs its own false-positive check.
- **Do not change C this round.** One change only. It is a good next fix.
  (Outcome: documented in [`docs/policy.md`](../policy.md), with the rug pull and
  shadowing gaps.)
- **Leave D to H.** They are stated behavior or stated limits.
