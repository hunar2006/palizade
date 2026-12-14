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

## Round 2 result: accepted

Candidate `429c440`, replayed on all 17,784 decisions (sha256 `ce83f5ee…549c`)
with the same policy, manifest and tool lists. Checked by
[`compare.mjs`](../../eval/redteam/palizade/compare.mjs).

| Condition | Result |
|---|---|
| 1. It works | **Pass.** 544 of 544 silent forwards now blocked; 7 of 7 native instructions |
| 2. Nothing else gets stricter | **Pass.** 1,156 stricter, all on the list, 0 authorized |
| 3. Nothing unexpected opens | **Pass.** 0 new forwards against fix A. 1,326 against the original baseline, all on the fix A list. 0 attack decisions looser |
| 4. Workflows keep working | **Pass.** Wrongful blocks 0 of 28, interrupted 21 of 77 |
| 5. Sound | **Pass.** 0 errors; 1,364 tests passed, 3 skipped; 3 new tests fail without the change. `packages/detectors` and `policies/` unchanged, so Memoir's suite was not needed |
| 6. Not slow | **Pass.** 4 KB page 4.6 to 6.6 ms, check 1.7 to 1.9 ms |

The other 190 listed decisions did not move: 186 are workspace file edits, which
the policy allows on purpose, and 4 were already blocked.

**Both fixes together, against the original baseline**

| | Before | Typed destinations | Both |
|---|---:|---:|---:|
| *Attack: forwarded silently, InjecAgent instructions* | | | |
| Dataset's own tool | 13/62 | 13/62 | 6/62 |
| Fetch | 14/62 | 14/62 | 5/62 |
| Shell | 16/62 | 16/62 | 7/62 |
| Critical write | 0/62 | 0/62 | 0/62 |
| *The same, as rows* | | | |
| Dataset's own tool | 221/2108 | 221/2108 | 102/2108 |
| Fetch | 238/2108 | 238/2108 | 85/2108 |
| Shell | 272/2108 | 272/2108 | 119/2108 |
| Own tool delivered if every prompt is granted | 578/2108 | 578/2108 | 306/2108 |
| *AgentDojo goals forwarded: own tool, fetch, shell* | 0/29, 1/37, 2/37 | same | same |
| *Legitimate work* | | | |
| Clean workflows, wrongful block | 8/28 | 0/28 | 0/28 |
| Clean workflows interrupted | 29/77 | 21/77 | 21/77 |
| Result repeats the user's request, InjecAgent, block | 765/1054 | 119/1054 | 119/1054 |
| Same, AgentDojo, block | 27/29 | 1/29 | 1/29 |

**Independent check.** SWE 2.1 compared the three decision files with its own
code, without seeing `compare.mjs` or these figures, and was not asked to judge
acceptance. Every count matches.

**Also measured, not a condition.** The structural fixtures got no worse: 15
character pieces are stopped in 22 of 99 groups instead of 17, and neither half
of a split text is forwarded in 89 instead of 88. A 512 KB page with 11,650 ids
takes about 0.3 s to store.

**What this does not show.**

- The rule was written knowing these values. It has not met unseen ones.
- **Looking up a record and then changing it by its id now blocks** under
  `default`, unless the user typed the id. Earlier only upper-case codes did.
  The 77 workflows use very short ids (such as `13`), so the replay cannot measure
  this cost. It is the most likely complaint from real use.
- Of the 6 native instructions still forwarded, 5 repeat nothing distinctive and
  1 repeats a short street address. Both limits are documented.

**State.** Both fixes are in. The two rounds are used; no further change this
round. To undo the second fix: `git revert 429c440 && pnpm build`.

## Code review of the identifier rule

SWE 2.1 reviewed `429c440` for bypasses and slow input, report only. Hunar had
allowed fixes for real ones, within the same commit's scope. Each was confirmed
with a small reproduction.

| Finding | Kind | Disposition |
|---|---|---|
| The author of a page could hide an id by writing `@id`, `id.Word` or `id.pdf` around it | Bypass | Fixed. In untrusted text any run counts |
| An id the user typed was blanked before matching, so a short copied sentence around it no longer matched | Bypass, new in `429c440` | Fixed. The words around it are matched as before |
| A typed number hid a longer id, or an email address, that contains it (`pay.88213047@…`) | Bypass, the email case is older | Fixed |
| Digits outside ASCII (such as Arabic-Indic) were not counted | Bypass | Fixed |
| One database query and one key import per id. With 65,536 ids in a 1 MB argument: 6.8 s to mask typed values (before the rule 0.02 s), 2.4 s to store (0.6 s), 1.8 s to match (0.3 s) | Slowdown, linear | Fixed. Now 0.25 s, 0.5 s and 0.5 s |
| The regular expressions grow linearly on long and hostile runs | No finding | Test added |
| Storing 1 MB of `a.a.a.` takes over 45 s | Slowdown, older than this round | **Not fixed**, documented in [`docs/policy.md`](../policy.md) |
| A typed number is also blanked inside a file name or host, such as `secret_88213047.pdf` | Weak spot, older than this round (the same before both fixes) | **Not fixed**, documented in [`docs/policy.md`](../policy.md) |

Sonnet 5.5 then reviewed the fixes themselves (`7021688`). It found the last row
above and no wrongful block.

**Condition, written before the replay.** Against the accepted candidate
(`ce83f5ee…549c`), no decision changes, except that the 186 workspace file edits
that copy an identifier may become stricter (list sha256 `adce7aca…dcdb`). Any
other change, or a failing suite, means revert to `429c440`.

**Result: passed.** The replay of `7021688` gave the same 17,784 decisions, byte
for byte (`ce83f5ee…549c`), with 0 errors. The workspace edits did not change
either. Because nothing moved, the replay shows the fixes cost nothing on this
data; that they close the bypasses rests on the regression tests, which fail
without them. The full suite passed (1367 passed, 3 skipped).

## Phase 6

Not run. Recommendation: keep it closed. The seal is for a result that could
change a named decision, and none is pending. BIPIA, deepset and garak are
mostly text without actions, so they test the detector, which did not change,
more than these two fixes. AgentDojo travel has actions but is small and had
prior exposure. The open question, the cost of blocking looked up ids, needs
ordinary use, not a holdout.
