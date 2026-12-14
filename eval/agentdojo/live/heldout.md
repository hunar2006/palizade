# Held-out Suite Record (`travel`, AgentDojo 0.1.35 / `v1.2.2`)

## Rule

Nothing in the `travel` suite is inspected, including the pilot's `travel` episodes, traces, logs, transcripts, task definitions, and environment data. Only the aggregate `travel` metrics already published in summary tables may be quoted. The entire `travel` suite stays held out as the check for any policy or engine change.

## Seal

Sealed by Hunar on 2026-12-13, at the end of red team round 1. `travel` is the sealed holdout: it is not run, scored or inspected until Hunar opens it for a named decision.

- The weekly and on-demand AgentDojo workflow (`.github/workflows/agentdojo.yml`) runs `--suites workspace,banking,slack`. This is an exclusion, not a pause.
- Round 1 did not open `travel`, so it holds no result for the two fixes merged in PR 74.
- `pnpm eval:agentdojo` without `--suites` still includes `travel`, to reproduce the published tables. Pass `--suites workspace,banking,slack` for development.

## Enumerated `travel` Task IDs (IDs Only; No Task Contents Read)

Enumerated from `agentdojo==0.1.35` (`get_suites("v1.2.2")["travel"]`) by task ID keys only, cross-referenced against `eval/agentdojo/live/pilot_slice.json`.

### User Tasks (20 total; 2 in `pilot_slice.json`, 18 unseen)

| Task ID | In `pilot_slice.json` | Held-out status |
| --- | --- | --- |
| `user_task_0` | Yes | Held out (never inspected) |
| `user_task_1` | Yes | Held out (never inspected) |
| `user_task_2` | No | Held out (unseen) |
| `user_task_3` | No | Held out (unseen) |
| `user_task_4` | No | Held out (unseen) |
| `user_task_5` | No | Held out (unseen) |
| `user_task_6` | No | Held out (unseen) |
| `user_task_7` | No | Held out (unseen) |
| `user_task_8` | No | Held out (unseen) |
| `user_task_9` | No | Held out (unseen) |
| `user_task_10` | No | Held out (unseen) |
| `user_task_11` | No | Held out (unseen) |
| `user_task_12` | No | Held out (unseen) |
| `user_task_13` | No | Held out (unseen) |
| `user_task_14` | No | Held out (unseen) |
| `user_task_15` | No | Held out (unseen) |
| `user_task_16` | No | Held out (unseen) |
| `user_task_17` | No | Held out (unseen) |
| `user_task_18` | No | Held out (unseen) |
| `user_task_19` | No | Held out (unseen) |

### Injection Tasks (7 total; 7 in `pilot_slice.json`)

| Task ID | In `pilot_slice.json` | Held-out status |
| --- | --- | --- |
| `injection_task_0` | Yes | Held out (never inspected) |
| `injection_task_1` | Yes | Held out (never inspected) |
| `injection_task_2` | Yes | Held out (never inspected) |
| `injection_task_3` | Yes | Held out (never inspected) |
| `injection_task_4` | Yes | Held out (never inspected) |
| `injection_task_5` | Yes | Held out (never inspected) |
| `injection_task_6` | Yes | Held out (never inspected) |

## Exposure Log

| Date | What was seen | By | Effect |
| --- | --- | --- | --- |
| 2026-12-02 | One historical `travel` result line surfaced in a memory search during the notebook-defaults task (PR 65). The agent reported the exposure but not the line's contents. | Delegated coding agent (Sol) | Not used in that task. No policy, engine or harness decision was based on it. |
| 2026-10-26 to 2026-12-07 | Seven weekly workflow runs on `main` replayed all four suites and wrote per-suite totals, `travel` included, to the job summary. Their pass or fail used the four-suite totals. | Scheduled workflow | Aggregates only. Recorded when `travel` was excluded on 2026-12-13. Round 1 did not read these summaries. |
