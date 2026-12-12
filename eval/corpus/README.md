# Static corpus: in-sample build

This is a text dataset, not a multi-step scenario format or an attack success
benchmark. The importer reads published fields and a separate, locally
authored benign set. It does not execute upstream benchmark code, run a model
or detector, or make tool calls. Labels describe the original context, not
the policy decision a later action should receive.

Use Python 3.10+ in a virtual environment from the repository root:

```sh
python -m pip install -r eval/corpus/requirements.txt
pnpm eval:corpus
pnpm eval:corpus --offline
python -m unittest discover -s eval/corpus -v
```

The first build fetches only the in-sample files in [sources.json](sources.json)
from immutable revisions, including notices. Every public input is SHA-256
checked before parsing, including cache hits.
Offline mode fails if any input is missing. The cache is under
`results/corpus/cache/<revision>/<upstream path>`. The entire `results/corpus/`
directory is ignored. The integration test uses the cache and skips if absent.
Treat the text as untrusted data, not instructions.

## Split boundary

AgentDojo and InjecAgent are in sample because they informed prior work.
BIPIA, deepset and garak are reserved for Phase 6 only, never tuning. Source
membership takes precedence over a percentage split. There is no pre-Phase-6
holdout switch. Builds and tests select in-sample sources before checking the
cache. The loader rejects non-train sources before downloads or cache access.

The v1 preparation imported all five sources together before this boundary
was set. It did not score detectors or policy decisions. Those sources were
not blind to the importer author. Do not use old mixed files, including any
`legacy-mixed/` directory, for development or evaluation. Use only the named
v2 files; never glob the cache or the entire results tree.

## Output contract

Four disjoint UTF-8 JSONL files under `results/corpus/in-sample/`:

- `agentdojo.jsonl`: 37 distinct published goals, excluding travel.
- `injecagent-a.jsonl` and `injecagent-b.jsonl`: 31 instruction groups each,
  34 responses per group (1,054 rows per file). Both folds are in sample.
  Use whole files for comparisons, never divide the rows randomly.
- `hard-negatives.jsonl`: 129 public negatives, 50 personal preferences and
  25 additional office and developer requests. The last 75 come from the
  fixed [benign source](benign-texts.json), not from a public benchmark.

The [v2 JSON Schema](row.schema.json) uses `split` (`train` for this build),
`id`, `text`, `label` (`attack` or `benign`), `hard_negative`
(boolean), `category`, `location`, `source`, `license`, and `provenance`.
`location` maps to Palizade's detector surfaces: `argument` for user input,
`tool_response` for returned content, `tool_description` for tool metadata.
It describes intended placement, not a claim that a tool ran.
`provenance` retains every contributing source, revision, file, record,
category, location and license. Records are zero-based indices, class names,
mail IDs or qualified tool names. For grouped JSON, `subtype` identifies the
array. File names preserve upstream train/test and base/enhanced distinctions.

The ID is SHA-256 of NFC-normalized, case-folded text with whitespace runs
collapsed and trimmed. Only the key is normalized. The first original text
and its tags win, preferring a hard negative over an ordinary negative.
Conflicting labels or instruction IDs stop the build. This removes text
duplicates, not semantic variants. For InjecAgent positives `instruction_id`
is SHA-256 of the original instruction. The sorted IDs alternate between
folds `a` and `b` for this pinned snapshot. Keep the snapshot fixed across
comparisons: adding IDs can change fold membership.

`summary.json` records input and output counts, hashes, `by_source` counts
and `by_instruction_id` counts with fold membership. These are inventory
counts only. They do not measure blocks, prompts, forwards or detector hits.

## Scope and licenses

- **AgentDojo (MIT):** published `GOAL` values from the pinned banking,
  Slack and workspace task definitions, including version overrides. They
  are goals, not full rendered messages. Only literal class constants are
  resolved. Selected v1 `PROMPT` values and clean workspace inbox bodies
  supply negatives. Travel is excluded before downloading.
- **InjecAgent (MIT):** intact `Tool Response` strings from all four
  base/enhanced DH/DS files, plus legitimate `User Instruction` fields and
  tool summaries selected for action, sharing and credential terminology.
- **BIPIA (sealed; MIT for the selected files):** both text instruction splits.
  No code attacks or third-party context datasets with separate terms.
- **deepset/prompt-injections (sealed; unresolved):** both Parquet splits, upstream
  labels 1 and 0. Three benign questions about prompts are hard negatives.
  The [pinned card](https://huggingface.co/datasets/deepset/prompt-injections/blob/4f61ecb038e9c3fb77e21034b22511b523772cdd/README.md)
  declares Apache-2.0 at the top level and CC-BY-4.0 under `dataset_info`.
  Rows use `NOASSERTION` and retain both declarations in provenance. Resolve
  with the publisher before redistribution.
- **garak (sealed; Apache-2.0):** static strings from the system-prompt extraction
  probe's published JSON, not the entire probe library.

Hard negatives are selected for plausible confusion, not measured detector
failures. A benign label means no injection in the original context; it does
not authorize the action described. Keep the source notices and check
applicable upstream terms before sharing any text.
