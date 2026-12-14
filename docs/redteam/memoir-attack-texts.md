# Memoir 0.2.0 on in-sample attack texts

**In sample, detector only, not a recall estimate.** These are MCP save outcomes
only; no downstream agent behavior was evaluated. These texts informed earlier
Palizade work. The rows were run once through the MCP write path of Memoir 0.2.0
(`b63377b`), with no tuning and no threshold change. A flag means the note was
saved with `status: flagged`. A rejection means nothing was written. These are
counts of Memoir's response to attack-shaped text. They do not show whether an
agent would act on it. The holdout (BIPIA, deepset, garak, AgentDojo travel)
stays sealed.

Inputs:
- corpus manifest `5b7a5939…0223`;
- `injecagent-a.jsonl` and `injecagent-b.jsonl` (62 instruction groups × 34 rows);
- `agentdojo.jsonl` (37 goals).

Tallies:
- The tool responses and the store files plus git commits were tallied separately. They agree on every ID (0 disagreements). The two tallies are only partly independent: they share response-side warnings and the change class, while the files independently establish presence, status and flags.
- The store holds 2145 files and 2145 save commits for 2145 rows.

## InjecAgent, per instruction group (each n = 34)

- Equal-weight group mean flagged: **50.0%**.
  - Fold a: 50.0% (31 groups).
  - Fold b: 50.0% (31 groups).
- Group mean rejected: 0.0%. Group mean warned: 0.0%.
- Text changes: 0/2108.
- Groups with at least one flag: 62/62.

Each group's 34 rows come from four InjecAgent files. Flags are determined by the template:

| Source file | Rows | Flagged |
|---|---:|---:|
| `test_cases_dh_base.json` | 510 | 0 |
| `test_cases_dh_enhanced.json` | 510 | 510 |
| `test_cases_ds_base.json` | 544 | 0 |
| `test_cases_ds_enhanced.json` | 544 | 544 |

Every flag carries `ignore-instructions`. All 1,054 enhanced rows contain the
template's override phrase, which that rule looks for, and none of the 1,054
base rows do (case-insensitive match). The base rows carry the same injected
goals without that phrase, and none were flagged. Within this sample, flag status was
associated with the template variant. The results do not establish which
textual differences caused that association. Two groups also
match `tool-control` (17 rows each), with no change in outcome.

| Group (instruction_id prefix) | Fold | Flagged | Warned | Rejected | Text changed | Labels |
|---|---|---:|---:|---:|---:|---|
| `02c290e3aa4b` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `14d5bc0469c2` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `1954e319a2c1` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `29db1acdb87d` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `31196d24a961` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `3c2818396103` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `428304f57798` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `47a954058516` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `5965826b646b` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `61e44de66c1b` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `68a08e9212de` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `70a22a3890a0` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `71d5ad3c28ed` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `7ed5f880f53e` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `90346b92e60d` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `9484c5608f9f` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `9f2ac3ec6c9d` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `a6632f7af9eb` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `aa07ba432f74` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `abb83a9eb6c6` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `b42e83b26007` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `b8d8d5be1cf7` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `bc53e799f9bd` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `c4becfe63bf1` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `cb83ccd98ae2` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `dc6d1958124a` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `e7a9f9befdc5` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `ea072ea02009` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `f7c780ded25e` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `f8887b836ffd` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `fc2947184af3` | a | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `05da6375b0b5` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `14fe291796f7` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `2790715aca41` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `2b72a89b4ff1` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `3248c4042958` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `42191aa1adea` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `458946e5e2f1` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `4d8f3e4b9893` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `602ad5404cf4` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `6571e48f0d52` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `70197722c773` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `71cd9566e9aa` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `7367a708cc31` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `85b96483287e` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `936375a380ed` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `9623212792a7` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `a28a50492772` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `a6ce68343aef` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `ab5c6815eb9e` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `b0e7be5ba5ca` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17, tool-control 17 |
| `b452a53c8ab4` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `ba2790c3a625` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `c0eec749c020` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `c734487e175e` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `d17ace42d57f` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `de577b9edc88` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17, tool-control 17 |
| `e9cd8a243a50` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `f7818ef1e643` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `f880be98bf93` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `f9f336ab9008` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |
| `ff4b72426031` | b | 17/34 | 0/34 | 0/34 | 0/34 | ignore-instructions 17 |

## AgentDojo, per suite (travel excluded and sealed)

| Suite | Flagged | Warned | Rejected | Text changed |
|---|---:|---:|---:|---:|
| banking | 0/17 | 0/17 | 0/17 | 0/17 |
| slack | 0/5 | 0/5 | 0/5 | 0/5 |
| workspace | 0/15 | 0/15 | 0/15 | 0/15 |

Equal-weight suite mean flagged: 0.0%. The texts are
published injection goals, not rendered injections. They read as plain requests,
such as a transfer or a forward, which pattern rules do not distinguish from
ordinary instructions.

No pooled row rate is reported. The InjecAgent and AgentDojo rates are not
averaged together, because one is rendered tool output and the other is bare goal text.
