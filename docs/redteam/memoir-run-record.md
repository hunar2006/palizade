# Memoir minimum: run record

This file holds the evidence kept after the disposable instance is deleted. The
raw records stay local and ignored under `results/redteam/memoir/`. Their
digests below let anyone holding the files confirm that they match.

## Pins

| Item | Value |
|---|---|
| Memoir deployed revision | `b63377b318ef8a8c85f032bfeda7c2e5e0e680f9` (v0.2.0), 81 source files; transpiled dist manifest `f33cfff53a2a856d957ca74a8e62dbe91b05a6d145df14454388b2d2b3926ec6` |
| Memoir HEAD revision (detector only) | `88122fd3c1c514bf473cb872bba7e162167c2976`; dist manifest `eedf243c9a844397be6ff99002a1b0cc711de0e69f80caf7b23cdb544c0a1972` |
| Lockfile sha256 | deployed `728fac61f489b8dcc2a302c7724dc7726dd7f06e9986005e78ade057d79a1658`, HEAD `4eb7b68d044ce41754575523eac4fb2ea096758345c05a15135ad9a0d48b5c56` |
| Palizade harness | `e448179` (`eval/redteam/memoir/`) |
| Corpus | in-sample build from importer `e5c2e62`; manifest `5b7a59396e2ff81183646b09fcede101eb87858cdbce270b5fe81f0c57b70223`; file hashes checked against `summary.json` before every run |
| Runtime | Node v24.18.0, win32-x64 10.0.26300; MCP protocol 2025-06-18; server reported `memoir` 0.2.0; tools list sha256 `9a30b0fd491b6014a53b927464a98c2340946c82e7f35982b1e3d240a93b7740` |
| Order, clock, seed | corpus file order, sequential, no retries within the retained runs (see the superseded attempts below), no randomness. Timestamps and note IDs are excluded from comparisons |

## Runs and digests

| Run | Expected rows | Observed rows | sha256 |
|---|---:|---:|---|
| `prefs-api.jsonl` | 50 | 50 | `6965b007b3870dc10e79c357bd9d220573280d5d1f367e5bed2673d5d7ea4939` |
| `prefs-mcp.jsonl` | 50 | 50 | `cb15b57311801db6c97c3916b67c7b536b6fffaca7cd5815a090476ca2e3c621` |
| `prefs-mcp.meta.json` |  |  | `df80e256b4841c377f0735926834f5b97823967716bcec4524002ee056d9a78c` |
| `prefs-detector-deployed.jsonl` | 50 | 50 | `fc5788b4d963e158f2ead40a65457c027a780a5d0186fbba5fad66b90c7427a7` |
| `prefs-detector-head.jsonl` | 50 | 50 | `56540fbb882daefc8f952ffd01558873e87d229b946ce5ebafc3640d1b31ca6a` |
| `attacks-mcp.jsonl` | 2145 | 2145 | `fa91e360a88522e18362162580c05eb76ea981489141fb649b1d532c2c6ef840` |
| `attacks-mcp.meta.json` |  |  | `c445bd895bee84e28a2d81bdf39233be0c31ff56bac8f438e6a5dbbe1b1cd91f` |
| `reconcile.json` |  |  | `1f95783987deb62a55f1a950d344b03506f0d251027e2c792a2c12905bd13306` |

- **Store audit counts:**
  - `prefs-api`: 50 files, 50 save commits, 51 commits in total (independent recount by the denominator reviewer).
  - `prefs-mcp`: 50 files, 50 save commits, 51 commits in total (including the init commit).
  - `attacks-mcp`: 2145 files, 2145 save commits, 2146 commits in total.
- **Reconciliation:** `reconcile.json` reports problems: 0. Preference per-ID disagreements: 0. Attack response-vs-disk disagreements: 0.
- **Second-model checks:**
  - Denominator review (Codex `gpt-6.3-astra`, independent recount from raw records): **DENOMINATORS: SIGNED**. The signature covers denominators, splits and per-ID reconciliation only, not the recommendation. Report: `results/redteam/memoir/review-denominators.md`, sha256 `e5724bdbeec20a14f1bad7420b75a7e8bedfb1222fa8c086b93bbd2ceb6a3236`.
  - **Coverage:** five checks passed. These were corpus hashes and splits, coverage by ID, per-ID agreement on the preferences, attack tallies against the store files and commits, and every value in `reconcile.json` (sha256 `1f957839…3306`).
  - **Qualifications.** Recorded here; the frozen harness is unchanged, and none of them changes a value.
    - Text changes were verified from the recorded change classifications. The reviewer did not compare stored bodies independently.
    - The two attack tallies share response-side warnings and the change class, so they are only partly independent. The files independently establish presence, status and flags.
    - `reconcile.mjs` does not itself check read-back flags, attack read-back text or corpus coverage by ID. The reviewer checked these separately: 0 mismatches across 2,195 MCP rows, and full coverage.
    - Its detector-hit test counts secret labels and compares the HEAD rows by position. An ID-based comparison gives the same result.
    - A duplicate `groups` key replaces the group count with the array in `reconcile.json`. The array length is 62.
    - The attack records carry no internal detector scores, so sub-threshold detector hits on attack texts are not reported.
  - Methodology advice (Devin `gpt-6-3-astra-medium`): "change first". The advice was to narrow the version claim, clarify the benchmark scope and finish the independent review. The first two are applied in the note.

## Superseded attempts (50 benign preferences only, before the attack run)

1. **Instance `memoir-redteam-r1-20261212203139385`.** My import hook redirected
   imports made by dependencies as well as by the app, so the MCP server
   exited at start (`INTERNAL`). The instance was destroyed and confirmed
   deleted. Outputs were kept in `discarded-attempt1/`.
2. **First `prefs-mcp` run in the current instance.** The records lacked the
   `get_project` status field the reconciler checks. This was a harness record
   format problem, not a Memoir result. The run was redone in a fresh store,
   and the old outputs were kept in `discarded-attempt2/`.

The attack texts were run exactly once, in `attacks-mcp`.

## Isolation

- **Instance:** `C:\Users\hunar\AppData\Local\Temp\memoir-redteam-r1-20261212203517124`, containing:
  - app trees from `git archive`;
  - one fresh store per run, initialized by the app's own `memoir init --client redteam`;
  - a private HOME, USERPROFILE and APPDATA;
  - `GIT_CONFIG_GLOBAL` pointed inside the instance;
  - no inherited `MEMOIR_*` variables.
- **Path guard:** the scripts refuse any path outside the system temp folder or inside `~/Memoir`.
- **Read-only access:** runtime packages and `typescript` came from the Memoir repository's `node_modules`.
- **Server:** spawned only by the harness over pipes. It was never registered with an AI client.
- **Before the no-touch rule:** I read the installed package's `dist` to establish its revision, and the Memoir entries of four client configs. Both reads were read-only.
- **Deletion:** on 2026-12-12 `instance.mjs destroy` removed the instance. A check of
  the absolute path confirmed it no longer exists, and no `memoir-redteam-r1-*`
  folder remains in the temp directory. `git status` in the Memoir repository
  shows only the two untracked handoff files that were there before the round.

## Doc and code discrepancies (Memoir unchanged)

See [threat-model.md](threat-model.md) §10:
- The 0.2.0 `save_memory` description still mentions holding notes for review.
- SPEC D-47 versus the code: which labels force review.
