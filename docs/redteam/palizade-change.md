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
