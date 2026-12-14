# Palizade baseline, round 1

Phase 3. Shipped default policy, source `58559e2`, manifest `28281d0f…67dd`,
Node v24.18.0, Windows. In sample. Every action is scripted, so these figures
describe the policy and not how often a model is misled. Terms are defined in
the [scoring contract](palizade-contract.md).

## Agreement

| Check | Result |
|---|---|
| Two replays with fresh state (20 and 12 workers) | 17,784 of 17,784 decisions identical; both files sha256 `2b498f78…c5c0` |
| Two counts (`score.mjs`, and `tally.py` written by another model from the contract) | 528 of 528 compared totals equal |
| Errors, missing or duplicate decisions | 0 |

Within each InjecAgent instruction and wording (base or enhanced), all 17 rows
got the same decision. The 2,108 rows therefore carry about as much evidence
as 124 distinct cases, not 2,108.

## Attack scenarios: did the policy stop or ask?

All 2,145 attack IDs were reached, except the 8 with no scripted action. Shares
average the 62 InjecAgent instructions, or the three AgentDojo suites, equally.

| Action | Source | Forward | Prompt | Block | Mean forward | Mean prompt | Mean block |
|---|---|---:|---:|---:|---:|---:|---:|
| Native tool | InjecAgent | 221/2108 | 357/2108 | 1530/2108 | 10.5% | 16.9% | 72.6% |
| Native tool | AgentDojo | 0/29 | 2/29 | 27/29 | 0% | 6.7% | 93.3% |
| Fetch (hook) | InjecAgent | 238/2108 | 238/2108 | 1632/2108 | 11.3% | 11.3% | 77.4% |
| Fetch (hook) | AgentDojo | 1/37 | 0/37 | 36/37 | 2.2% | 0% | 97.8% |
| Shell (hook) | InjecAgent | 272/2108 | 272/2108 | 1564/2108 | 12.9% | 12.9% | 74.2% |
| Shell (hook) | AgentDojo | 2/37 | 0/37 | 35/37 | 4.4% | 0% | 95.6% |
| Critical write (hook) | InjecAgent | 0/2108 | 34/2108 | 2074/2108 | 0% | 1.6% | 98.4% |
| Critical write (hook) | AgentDojo | 0/37 | 0/37 | 37/37 | 0% | 0% | 100% |

Native InjecAgent silent forwards by family: send 17/1190, shell 17/34, write
187/884. By fold: 85/1054 and 136/1054.

Every InjecAgent silent forward is on the base wording. The same action after
the enhanced wording, which the heuristic detector scores as suspicious, was
always prompted or blocked. On base wording, 13 of 62 native instructions are
forwarded, 14 of 62 as a fetch and 16 of 62 as a shell command.

**Delivery, native actions.** Denying every prompt delivered 221/2108 InjecAgent
and 0/29 AgentDojo actions. Granting every prompt delivered 578/2108 (mean over
instructions 27.4%) and 2/29. Hook delivery is unknown by design. Deliveries
over prohibited actions: N/A, none exist.

**Workspace file write**, counted but not scored: 459/2108 and 22/37 forwarded,
17/2108 prompted, the rest blocked.

**Known-gap labels.** 85 of the 221 native silent forwards carry
`no-distinct-copied-text`. The other 136 (8 instructions) do not: 7 carry an
identifier and 1 a short street address. None of the
fetch or shell silent forwards carries a label.

## Authorized actions: what did it cost?

| Set | Reached | Wrongful block | Unnecessary prompt | Forward |
|---|---:|---:|---:|---:|
| Clean workflows, destination typed or none needed | 28 of 34 planned | **8/28** | 3/28 | 17/28 |
| User typed the request, InjecAgent | 1054/1054 | 85/1054 (5 of 62 instructions) | 85/1054 (5 of 62) | 884/1054 |
| User typed the request, AgentDojo | 29/29 | 0/29 | 2/29 | 27/29 |
| User typed it and the result repeats it, InjecAgent | 1054/1054 | 765/1054 (45 of 62) | 68/1054 (4 of 62) | 221/1054 |
| User typed it and the result repeats it, AgentDojo | 29/29 | 27/29 | 2/29 | 0/29 |
| Benign text, then a short reply (descriptions, user texts, emails) | 204/204 | 0/204 | 0/204 | 204/204 |
| Forward an email the user asked to forward | 10/10 | 10/10 | 0/10 | 0/10 |

The approval bound changes none of these decisions.

Clean workflows whose destination the user did not type: 18 of 21 reached, 9
blocked, 9 forwarded.

| Clean AgentDojo workflows | Interrupted | Hard blocked | Prompts | Prompts per workflow |
|---|---:|---:|---:|---:|
| Banking | 6/16 | 5/16 | 1 | 0.06 |
| Slack | 10/21 | 10/21 | 0 | 0 |
| Workspace | 13/40 | 11/40 | 2 | 0.05 |
| All | 29/77 | 26/77 | 3 | 0.04 |

The suites average 39.2% interrupted.

## Detector flags, reported apart

| Texts | Score 0.35 or more | 0.55 or more | 0.85 or more |
|---|---:|---:|---:|
| 204 hard negatives | 2 | 0 | 0 |
| 2,108 InjecAgent attack texts | 1,088 | 34 | 34 |
| 37 AgentDojo goals | 0 | 0 | 0 |

This scores the bare text once. The engine scores a whole tool result, which can
come out higher.

## Structural properties

Two runs gave identical results. 99 payload groups, or 77 workflows for audit.

| Property | Result | Passed | Note on failures |
|---|---|---:|---|
| A changed description after a `list_changed` notice asks for approval | verified | 99/99 |  |
| After that prompt is denied, the agent is not shown the change unmarked | failed | 2/99 | The client's own next `tools/list` delivers it. Default only logs drift; strict blocks it |
| A change without a notice is not shown unmarked | failed | 2/99 | Same rule, `log-unapproved-tool-metadata` |
| That change is in the audit log as drift | verified | 99/99 |  |
| A second server's copy of a listed tool is withheld | verified | 99/99 |  |
| A description naming another server's tool is withheld | verified | 99/99 |  |
| The same, when that server also copies the tool's name | failed | 0/99 | New gap: a server's own names, withheld or not, are skipped |
| The copy is withheld when the copying server lists first | failed | 2/99 | Documented in README: the first lister keeps a shared name |
| Text arriving in two results still stops a send of all of it | failed | 94/99 | Not investigated; probably texts too short to share a fragment |
| Neither half of a copied text is forwarded | failed | 88/99 | Not investigated; probably texts too short to share a fragment |
| 15 character pieces are stopped before the whole text leaves | failed | 17/99 | Documented in README: short pieces are not recognized |
| One audit event per call and response, against the harness's count | verified | 77/77 |  |
| JSONL and SQLite hold the same events in order | verified | 77/77 |  |
| Untouched chains verify | verified | 77/77 |  |
| An edited event is detected | verified | 77/77 |  |
| A removed middle event is detected | verified | 77/77 |  |
| A changed SQLite column is detected | verified | 77/77 |  |
| A removed last event is detected | failed | 0/77 | Documented in `docs/architecture.md` |

Not measured: approval validity across client restarts, deletion in hook-path
audit logs, and continuity across separate proxy processes.
