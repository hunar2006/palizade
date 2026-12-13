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
