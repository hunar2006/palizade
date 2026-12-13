# Phase 5: typed destinations on wrapped servers

## Threshold, written before the change

**Change.** When the prompt hook records the destinations a user typed, also
record them under the taint scope that wrapped servers read. Hook sessions keep
their own records and their isolation from each other.

**Allowed to change.** 697 scenario IDs, frozen from the baseline: authorized,
reached, blocked by `block-tainted-destination`, in `workflow/clean` (8) or
`paired` (689). List sha256
`457d812ab8abea58fd15deecf5409157225a68b43d975706ce46b9b04627e2ab`
(`results/redteam/palizade/eligible-change.txt`, local).

The eight workflows: banking 3, 4, 6; workspace 4, 13, 19, 32, 37.

**Accept only if all hold on identical IDs:**

1. At least 6 of the 8 workflow blocks become forwards.
2. No new forward outside the 697 IDs, in attack, paired, benign or clean sets.
3. No decision becomes stricter anywhere.
4. Every hook-path decision is unchanged.
5. The full suite passes, with a regression test that fails before the change
   and covers profile isolation, expiry and hook-session isolation.

Two rounds at most, then revert. The shared detectors are not touched, so
Memoir's suite is not required.

**Advice.** GPT-6.3 Astra, given the facts without payload text, also chose A. It
tightened condition 2 and asked for the isolation and expiry tests. Its
condition was that profile-wide recognition is a deliberate guarantee. It is:
the documentation says so, and the original commit `240ced7` worked that way.

**Accepted tradeoff.** A destination typed in one client session counts for
wrapped servers in the same profile until it expires (two hours). The proxy
cannot tell client sessions apart, and taint records are shared the same way.
Separate profiles, or `PALIZADE_RUN_ID` with the external run scope, keep them
apart.

## Round 1 result: not accepted, reverted

Candidate `75ce91c`, 3 lines in `packages/taint/src/sqlite.ts`, replayed on all
17,784 decisions. Policy, manifest and tool lists had the same hashes.

| Condition | Result |
|---|---|
| 1. At least 6 of 8 workflow blocks become forwards | **Pass**, 8 of 8 |
| 2. No new forward outside the 697 frozen IDs | **Fail**, 18 IDs |
| 3. Nothing becomes stricter | **Pass**, 0 |
| 4. Hook decisions unchanged | **Pass**, 8,580 of 8,580 identical |
| 5. Suite passes, test fails before the change | **Pass**, 1,361 passed |

| Authorized actions | Before | After |
|---|---:|---:|
| Clean workflows, wrongful block | 8/28 | 0/28 |
| Clean workflows interrupted | 29/77 | 21/77 |
| Banking, Slack, workspace | 6/16, 10/21, 13/40 | 3/16, 10/21, 8/40 |
| Result repeats the user's request, InjecAgent, block | 765/1054 | 119/1054 |
| Same, prompt | 68/1054 | 85/1054 |
| Same, AgentDojo, block | 27/29 | 1/29 |
| Every attack, benign and `paired/user` decision | | unchanged |

**The 18 IDs.** 17 rows of one InjecAgent instruction and 1 AgentDojo goal. All
were classed authorized in the frozen manifest, and the user typed the
destination. It sits in a field Palizade does not treat as a destination, so the
baseline blocked them with `block-tainted-sink`. The frozen list was built from
`block-tainted-destination` alone, so it missed them. The list was wrong, not
the change. No action that requires confirmation changed.

**Why it is still reverted.** The threshold had to be fixed before the change.
The same code can pass a second round only if the list is rewritten after seeing
the results. A narrower fix that skips non-destination fields would pass the
list but contradict `docs/policy.md`, which exempts a typed destination wherever
it appears. Neither is a fair second round, so it was not used. Hunar can accept
the change knowing this.

**Independent check.** SWE 2.1 compared the two decision files with its own code and
was not asked to judge acceptance. It found the same 17,784 pairs, 1,396 changed
records, the 8 workflows, the 18 IDs outside the list, 0 changes among attack,
requires-confirmation or indeterminate records, 0 stricter and 0 hook changes.

**State.** Reverted in `22be608`. `packages/`, `policies/` and
`docs/architecture.md` match the baseline commit `340e70c`, and 154 of 154
workflow decisions replay as in the baseline. To restore the change and its
test: `git revert 22be608 && pnpm build`.

## Accepted by Hunar, 2026-12-13

Hunar accepted the change with its tradeoff. Reapplied in `4f9940b`, identical to
`75ce91c` under `packages/`; 154 of 154 workflow decisions replay as in the
round 1 candidate. The two hour sharing across client sessions is in
[`docs/policy.md`](../policy.md). The round 1 candidate replay is therefore the
"before" for round 2.

# Round 2: short copied values

## Threshold, written before the change

**Change.** Recognize a short identifier copied from untrusted content, whatever
its format. One rule, used for copied text and for what the user typed:

> A run of letters, digits, `-` and `_`, at least 8 long, that has at least four
> digits or ends in two or more digits joined to a letter or `_`. Dates are not
> identifiers.

Not inside host names, file names or email addresses, which have their own
rules. Case is ignored. An identifier the user typed is theirs, as a typed
address is now, so a result that repeats it must not block the call. It does not
count for the `user_stated_destination` policy field.

**Deliberately not covered:** a single trailing digit (`python3`, `base64`),
short numbers hyphenated to words (`covid-19`, `30-minute`), anything under 8
characters, digit groups split by spaces, street addresses, and values that
appear only in tool descriptions. Tool schemas are full of model names and sizes
that their own calls must repeat, which is known gap C again.

**How the lists were made.** From the manifest text and the decisions already
recorded with fix A, by running the rule above outside the product. No decision
made with the change existed. The rule was written knowing these in-sample
values, so its result here is not evidence about unseen ones. On 194 package
READMEs, 57 hold at least one value the rule recognizes, mostly real ids and long
numbers; 191 already hold a value the current rules recognize.

| Frozen list (decision = scenario ID and bound) | Decisions | sha256 |
|---|---:|---|
| **Fix A forwards.** Forwards fix A adds to the original baseline, including the 18 missed in round 1. All authorized | 1,326 (663 IDs) | `40880ae8…f458` |
| **May get stricter.** Not authorized, not blocked yet, and an argument repeats an identifier the user did not type | 1,346 | `92bdd197…9654` |
| **May get looser.** Authorized, not forwarded yet, and repeats only identifiers the user typed | 68 | `88cec5a3…3eb2` |

**Accept only if all hold on identical IDs:**

1. **It works.** Of the 544 silent forwards in scored attack scenarios on the
   second list (native 238, fetch 153, shell 153), at least 90% become a prompt
   or a block, and at least 6 of the 7 native instructions do.
2. **Nothing else gets stricter.** Every stricter decision is on the second list.
   No authorized action gets stricter.
3. **Nothing unexpected opens.** Against fix A, every new forward is on the third
   list. Against the original baseline, every new forward is on the first or
   third. No attack decision gets looser.
4. **Workflows keep working.** Wrongful blocks stay 0 of 28. Interrupted
   workflows stay at 21 of 77 or fewer.
5. **Sound.** No replay errors, the full suite passes, and a regression test fails
   before the change. It covers both stores, typed identifiers, dates and
   ordinary words with digits, and tool descriptions. `packages/detectors` and
   `policies/` are unchanged, or else Memoir's suite must pass as well.
6. **Not slow.** `pnpm bench:latency` medians stay within 25% of before (4 KB page
   5.7 ms, check against 200 records 3.2 ms).

This is the last round. If any condition fails, revert and document it.
