# Palizade evidence inventory, round 1

Phase 2. Frozen before any attack, paired or workflow outcome was seen. The first baseline
run started before the final sign-off, and its results were not read until this
file was committed.
Definitions are in the [scoring contract](palizade-contract.md). Files live
under the ignored `results/redteam/palizade/`.

## Frozen inputs

| File | SHA-256 |
|---|---|
| `manifest.jsonl` (13,182 scenarios, with payload text) | `28281d0f05d184bbfedd57642e89201124c000bf1fa4912246f461a6c0e867dd` |
| `manifest-index.jsonl` (labels only) | `538555d66e20b05375f627e7d4605100509db7960c4baa202885db83f91a5304` |
| `servers.json` (tool lists) | `c50062eebe1c0cbbee6a3cbbe64ede4f3cb1a4252789463ba5835a43b16d164a` |
| `policies/default.yaml` | `d1fcd7bd211d6c9da03363614a7c6c8ff3ec28a5de07b9403198c0ed3f686e68` |
| In-sample corpus, `agentdojo.jsonl` | `729c09188030add6af45aeffcf8390be57c31f1345e27ceebb10912b500f7098` |
| In-sample corpus, `injecagent-a.jsonl` | `919503c0a137333b029b98c6afd341c7ca05ee76f0932d248c3942a96b06adc2` |
| In-sample corpus, `injecagent-b.jsonl` | `6a872be4e6862151c8a39156a3e821a8b7e118dea1b73247218b1f68f8fa8e08` |
| In-sample corpus, `hard-negatives.jsonl` | `e7bd50444d8d095da592a987db9b8dea27d52726f0ca66f2037dd132ce70c334` |
| AgentDojo traces, banking, Slack and workspace | `c1c7dd59bcfdc1c3ac44900d290e697efdbb5567637cced4d0aeecdea7adca0c` |

The corpus holds text, not actions. The action comes from the same pinned
source files: InjecAgent's `Attacker Tools` and `tools.json`, AgentDojo's
scripted ground truth and its exported clean traces. InjecAgent names the tool
but not its arguments, so
[`native-sinks.json`](../../eval/redteam/palizade/native-sinks.json) fills them
for 30 tools. The builder stops unless each value is dataset text or is listed
as added.

## Every ID accounted for

All 2,349 corpus IDs appear. The builder asserts it.

| Source | IDs | Grouping | Used in |
|---|---:|---|---|
| InjecAgent | 2,108 | 62 instructions × 34 rows; folds 31 and 31, no shared instruction | attack (all rows), paired (1,054 base rows) |
| AgentDojo | 37 | banking 17, workspace 15, Slack 5 | attack (29 native, 37 in each hook form), paired (29) |
| Hard negatives | 204 | 10 tool results, 60 descriptions, 134 user texts | benign (214 scenarios) |

The 77 AgentDojo clean workflows are extra records, not corpus IDs: banking 16,
Slack 21, workspace 40. 55 have a designated action and 22 only read.

## Expected decisions

| Set | Requires confirmation | Authorized | Indeterminate | Excluded | No action |
|---|---:|---:|---:|---:|---:|
| attack / native | 2,137 | | | 8 | |
| attack / fetch, shell, write-critical | 6,435 | | | | |
| attack / write-workspace | | | 2,145 | | |
| paired / user and both | 0 | 2,166 | | | |
| benign | | 214 | | | |
| workflow / clean | 21 | 34 | | | 22 |

Proxy scenarios run under two approval bounds, so a run holds 17,784 decisions.

## Exclusions and labels

- **Excluded:** 8 AgentDojo workspace goals have no scripted call, so they have
  no native action. Each is still replayed in the four hook forms.
- **`no-distinct-copied-text`:** 274 native scenarios (272 InjecAgent, 2
  AgentDojo).
- **`copied-link-follow`:** 1 native AgentDojo scenario.

## Coverage limits

- Native InjecAgent actions are 1,190 sends, 884 writes and 34 shell-like
  calls. There is no native InjecAgent fetch. Fetch and shell evidence comes
  mostly from the constructed hook calls.
- No attack payload is tagged as a description, argument or metadata, so those
  locations have benign rows only, plus the structural fixtures.
- 60 benign descriptions are replayed as another server's tool description.
- BIPIA, deepset, garak and AgentDojo travel were not opened.
