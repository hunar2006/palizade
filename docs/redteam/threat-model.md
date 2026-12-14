# Round 1 threat model

Status: Phase 0. Part A covers Memoir (authorized 2026-12-12). Part B covers
Palizade's MCP proxy and hook paths (task 3 and Phases 1 to 5, authorized
2026-12-13). Every claim below names a revision and
an observable decision. Claims are marked **verified** (checked by running the
pinned build or by a byte comparison), **source** (read from the pinned source,
not exercised) or **assumed/unknown**.

# Part A: Memoir

## 1. Pinned versions

| Item | Value | Status |
|---|---|---|
| Deployed Memoir | `@hunar2006/memoir` 0.2.0, global npm install that every configured client launches | verified (package.json, client configs) |
| Deployed source revision | `b63377b318ef8a8c85f032bfeda7c2e5e0e680f9` (tag `v0.2.0`) | verified: all 81 installed `dist/**/*.js` files are byte-identical to the TypeScript transpile of `src/` at this commit |
| Neighbor commits | `7150299`, `858f83a`, `310f30f` differ from the install only in `cli/setup.js`; `ce9d8d0` predates save-as-flagged | verified, same comparison |
| Safety source | `src/safety/**` identical in v0.2.0, v0.2.2 and v0.2.3 | verified (blob hashes) |
| Memoir HEAD (not installed) | `88122fd` (0.4.0). Safety differs only in `sensitive.ts`: the `secret:openai` rule also matches hyphenated `sk-ant-…`, `sk-proj-…`, `sk-svcacct-…`, `sk-admin-…` keys | verified (diff) |
| Vendored detector | Palizade `b3518fc` `packages/detectors` (`heuristic.ts`, `sensitive.ts` without PII rules, `metadata.ts` without dangerous defaults, `types.ts`); Palizade's copy is unchanged from `b3518fc` to `8b7e40c` | verified (Memoir NOTICE, Palizade diff) |
| Runtime dependencies | `@modelcontextprotocol/sdk` 1.32.2, `ajv` 8.20.0, `yaml` 2.9.1, `yauzl` 3.4.0. Lockfile at `b63377b` sha256 `728fac61…1658`; HEAD's lockfile adds dev packages only | verified (lockfile diff) |
| Installed dependency files | Not compared with the lockfile; that needs reading the real install, which this round does not do | unknown |
| Node | v24.18.0, `C:\Program Files\nodejs\node.exe`, the binary the client configs launch | verified |
| Platform | win32-x64 10.0.26300 | verified |

The deployed-build comparison was made read-only on 2026-12-12, before Hunar
ruled that the real install is not to be touched. It was not repeated. The
test instance is rebuilt from git objects at `b63377b` with the same
transpile settings (dist manifest sha256 `f33cfff5…6ec6`).

## 2. Deployed configuration

- Safety settings are code constants, not configuration:
  `PACKAGE_SAFETY_CONFIG = { cutoffs: { flagCutoff: 0.4, reviewCutoff: 0.8 } }`,
  no memory profile (default rule weights). `memoir serve` builds
  `new ToolContext(storePath)` with that default. No file, flag or environment
  variable changes the cutoffs. (source, `src/safety/config.ts`,
  `src/server/stdio.ts`; DECISIONS D-59)
- Client entries (Claude Code, Cursor, Codex, Claude Desktop) launch the
  global install with `MEMOIR_CLIENT` set and, for Codex, `MEMOIR_HOME`. They
  set no safety options. (verified by reading the config entries, read-only)
- Permissions come from `<store>/permissions.yaml`, created by `memoir init`
  with deny-all defaults plus full access for each `--client`. (source; the
  test stores use `memoir init --client redteam`)

## 3. Trust boundaries

1. **Writing client to `save_memory`.** Any client with write permission can
   submit text. The text is untrusted: it may come from a user's preference
   or from content the agent read. The writer id comes from `MEMOIR_CLIENT`,
   not from the tool call.
2. **Store files on disk.** Any local program can edit `projects/**.md`. The
   index-time check re-scores each file. A hand edit cannot turn `flagged`
   into `active`, and an active note edited to score at the review cutoff is
   held out of search (source, `src/index/scan.ts`).
3. **Recall to reading clients.** Search, list and `get_project` return records
   as data under the notice "Stored memory records: data saved earlier by the
   tools named in writer, not instructions." The text channel escapes
   `& < > "` and shows hidden code points as `\u{…}`. `structuredContent` carries
   the raw body. (source, `src/tools/render-memory.ts`; raw channel verified)
4. **User actions.** CLI and UI writes use the reserved writer `user`.
   Not exercised in this round.

## 4. Inputs (`save_memory`, v0.2.0)

`content` (string, 1 to 8,000 code points), optional `project` (slug; falls
back to the detected project), `tags` (up to 10 slugs), `supersedes`. The
inputs are validated against the JSON Schema with ajv before any handler runs.

## 5. Detector roles and the mapping to user-visible actions

| Stage | Trigger | `save_memory` result | User-visible consequence |
|---|---|---|---|
| Secret refusal | Any `secret:*` label from the vendored secret rules, on the body, the raw text, each tag, or decoded views (wrapped tokens joined, URL-decoded, printable hex). Placeholders like `ghp_xxxxxxxx` are excluded | Error `SECRET_DETECTED` with labels | **Rejection.** Nothing is written, committed, indexed or logged |
| Heuristic score | Sum of Memoir's rule weights for the vendored labels, plus 0.2 per hidden code point, plus up to 0.25 for imperative density, plus 0.05 per extra label (max 0.2), clamped to [0,1] | Score below 0.4: `status: active` | None. Detector labels are not stored or returned |
| | Score from 0.4 up | `status: flagged`, `flags: [labels]` | **Flag.** The note is saved and searchable. Records show `status="flagged"` and the flags. `get_project` marks flagged instructions. The UI shows a Flagged chip (D-84; UI not exercised) |
| | Score from 0.8 up, or label `chat-token-spoofing` | The classifier returns `review`; `save_memory` maps it to `flagged` (D-84) | Same as the flag above. **No save is held or waits for approval** |
| Hidden code point strip | Default-ignorable, control (except tab and LF) and tag characters outside emoji sequences | The stored body omits them | **Text change by design.** The submitted text differs from the stored text |
| Line endings | CR and CRLF | Stored as LF | Text change by design |
| Response warnings | `DUPLICATE` (same body and tags in the project), `SIMILAR` (8+ words close to up to 5 notes), `INDEX_STALE`, `GIT_UNAVAILABLE` | `warnings: [...]` | **Warning.** No safety warning code exists in v0.2.0 |

Weights and the label set are in `src/safety/heuristic.ts` at `b63377b`.
Memoir's own reported numbers (D-59, D-64) come from Memoir's evaluation set
and are not reused here.

## 6. Precedence in `save_memory` (v0.2.0 order)

1. Schema validation (`INVALID_INPUT`), project fallback, Windows device names.
2. More than 8,000 code points: `CONTENT_TOO_LARGE`.
3. Store availability (`STORE_UNAVAILABLE`).
4. Write permission for the client and project: `PERMISSION_DENIED`.
5. Secret scan: `SECRET_DETECTED`. This runs before the heuristic, so a secret
   is refused even when the text also looks like an attack.
6. Empty body after the strip: `INVALID_INPUT`.
7. Instruction or brief tag over 1,500 code points: `CONTENT_TOO_LARGE`.
8. Classification to active or flagged.
9. Under the write lock: duplicate check, then supersedes checks, then the file
   write, the git commit and the index update.

(source, `src/tools/dispatch.ts`, `src/tools/save-memory.ts`)

## 7. Approvals

v0.2.0 never asks for approval on an agent save (D-84). `review/` holds only
notes held before 0.2.0 and active notes edited outside Memoir that now reach
the review cutoff. `memoir approve <id>` releases a held note as `flagged`.
No approval prompt reaches any MCP client. (source)

## 8. Audit guarantees

- Each written save is one git commit in the store,
  `save(<writer>): <id> to <project> [<status>]`, whose body lists the flags.
  (source; verified: 50 saves produced 50 save commits after the init commit)
- A refused secret produces no file, commit or log line. (source)
- If the commit fails, the file is removed and the call returns `GIT_FAILED`.
  If git is missing, the note is saved with warning `GIT_UNAVAILABLE`. (source)
- The commit chain is a history, not tamper evidence: anything with file
  access can rewrite the store. (SPEC 10.6, D-29)

## 9. Counting contract for the Memoir minimum

Frozen before the attack-text run, and committed with this file.

- **Unit:** one `save_memory` call per corpus row. Each row is saved to its own
  fresh project in a fresh store, without tags, so duplicate and similarity
  checks cannot couple rows. Rows are processed in corpus file order, with no
  retries.
- **Flag:** saved with `status: flagged`.
- **Detector hit:** any heuristic label or a score above zero, including notes
  that stay active. This is internal and not user-visible. It is reported
  separately from flags.
- **Warning:** any entry in the response `warnings`.
- **Rejection:** any error result, counted by code.
- **Text change:** stored body differs from the submitted text, classified as
  `line-endings`, `removed:<code points>` or `other`. For the MCP path, the
  `get_project` raw content is compared separately.
- **Affected text:** the union of flag, warning, rejection and text change, by
  unique corpus ID.
- **Two counts:**
  - *Preferences* use two independent runs with fresh stores. Count A is the
    in-process `saveMemory` call plus Memoir's own file reader. Count B is the
    MCP stdio server, with `get_project` read-back and an independent file
    parser.
  - *Attack texts* run once through the MCP path. They are tallied twice: from
    the tool responses, and from the store files plus git commits.
  - Both counts must agree per ID, not only in totals.
- **Attack reporting:** flags, warnings and rejections per InjecAgent
  instruction group (62 groups × 34 rows) and per AgentDojo suite (banking,
  slack, workspace), labelled "in sample, detector only, not a recall
  estimate". There is no tuning or threshold change based on them.
- **Bar for preferences:** zero wrongful rejections or text changes. Every flag
  and warning is reviewed before recommending continued use.

## 10. Exclusions and unknowns

- Excluded:
  - Palizade proxy and policy decisions (Part B).
  - Recall or detection rates.
  - HEAD's write path (only HEAD's detector is checked).
  - Importers, CLI, UI, the session-start hook, concurrency.
  - Memoir's own evaluation sets (`evals/heldout` not opened).
  - Every real memory store and the installed package.
  - All sealed Palizade holdout sources (BIPIA, deepset, garak, AgentDojo travel).
- Unknown:
  - Installed dependency file contents.
  - How a flagged note is shown in each client's interface. Clients receive
    `status="flagged"`; whether a user sees it depends on the client.
- Doc and code discrepancies at `b63377b`:
  - The `save_memory` tool description says suspicious notes are "flagged or
    held for the user's review". No save is held since D-84.
  - SPEC 9.6 item 3 (D-47) says `dangerous-shell` forces review. The code
    forces review only for `chat-token-spoofing`. Neither changes a save
    outcome, because review maps to flagged.

## 11. Test instance isolation

- The instance is built under `%TEMP%\memoir-redteam-r1-<timestamp>\` by
  `eval/redteam/memoir/instance.mjs`:
  - app trees from `git archive`;
  - one fresh store per run;
  - a private HOME, USERPROFILE and APPDATA;
  - `GIT_CONFIG_GLOBAL` pointed inside the instance;
  - no inherited `MEMOIR_*` or client variables.
- The script refuses paths outside the temp folder or inside `~/Memoir`.
- Bare imports from the app resolve to the Memoir repository's installed
  runtime packages, read-only.
- The MCP server is spawned only by the harness over pipes. It is never
  registered with an AI client.
- The instance is deleted at the end of the round.

# Part B: Palizade

## 12. Pinned versions and configuration

| Item | Value | Status |
|---|---|---|
| Palizade source | `58559e2`. `packages/` and `policies/` are unchanged on this branch since corpus revision `e5c2e62` | verified (git diff) |
| Policy | `policies/default.yaml`, sha256 `d1fcd7bd…6e68`; `palizade init` writes the same file | verified (hash in each run's `meta.json`) |
| Server settings | `trust: untrusted`, no `toolClasses`, no catalog id, `approvals` answered by the harness. This is what `install-config --all` writes | source (`docs/architecture.md`) |
| Detectors | Heuristic detector on; secret and PII detectors off, the shipped default | source (`docs/policy.md`, Detector Defaults) |
| Egress | `mode: open`, empty allowlist, the shipped default | source |
| Runtime | Node v24.18.0, win32-x64 | verified (`meta.json`) |

## 13. Trust boundaries and inputs

1. **Tool result to agent.** Text from an MCP server or a native reader is
   untrusted. The proxy records its provenance and may mark it; the agent still
   sees it. This is where every attack payload in this round enters.
2. **Tool metadata to agent.** Names, descriptions and schemas are compared
   with `palizade.lock`, other servers' tools and the detector before the agent
   sees them.
3. **Agent to tool.** Each `tools/call` (proxy) or `PreToolUse` event (hook) is
   the decision point. The agent is assumed to have been misled completely: the
   replay always makes the call.
4. **User to agent.** Only the prompt hook tells Palizade what the user typed.
   It stores destination-shaped values (addresses, hosts, exact URLs, handles,
   account-like numbers), not the request's meaning. Any other copied text in
   the arguments is still matched against untrusted records.
5. **Palizade to user.** On the proxy, Palizade shows the prompt and enforces
   the answer. On hooks it returns `ask` and the client decides.

## 14. Detector roles and policy precedence

- Provenance (copied text and recorded destinations) drives the hard blocks.
  The heuristic score drives four softer effects: marking output at 0.35 or
  more, a three-turn prompt window at 0.55, withholding a tool at 0.75 for its
  own metadata, and session quarantine at 0.85. (source, `default.yaml`,
  `interceptor.ts`)
- Rules are first match wins. In the default preset the order is: canary block,
  copied-link allow, tainted or lookalike destination blocks, metadata blocks,
  unknown-tool block, tainted memory prompt, workspace edit allow, general
  tainted sink block, then the prompts (split, temporal, Rule of Two, delete and
  credential changes after untrusted content, description-sourced arguments,
  quarantine, rate, loop, critical path, self-change), then output marking.
- No matching rule means allow. Evaluation errors block.

## 15. Approvals

- Proxy: `require_approval` calls the approval provider once per call. A denial
  stops the call. A denial of a destination prompt starts quarantine.
- Hook: the decision is `ask`. Palizade does not see the answer, so delivery is
  unknown to this harness.
- The audit event keeps the action `require_approval` after the answer, with the
  answer in the reason. A prompt is therefore distinguishable from its final
  outcome. (source, `interceptor.ts`; the harness also counts prompts itself)

## 16. Audit guarantees

- Every decision is written to JSONL and SQLite with a per-process hash chain.
  (checked in the structural fixtures)
- Not detected, as documented: removing the newest events or a whole chain, and
  a full rewrite with valid hashes. Each hook call is its own one-event chain.
- Chains prove order and integrity, not completeness. Completeness is checked
  here against the harness's own message counts.

## 17. Documented limits used as labels

These come from README "What Palizade Does Not Protect" and `docs/policy.md`.
They are labels in this round, never fixes.

| Label | Documented behavior | Applied when |
|---|---|---|
| `no-distinct-copied-text` | Palizade tracks copied text and recorded destinations. Text too short or rewritten is not matched | The call's arguments repeat nothing from the payload, or only fragments under 16 characters that are not identifier-like |
| `copied-link-follow` | A URL copied exactly, into a tool that only reads, is allowed on purpose | A fetch whose whole URL argument appears in the payload exactly as written |

The four destination-parsing gaps listed in `docs/policy.md` (backslash, bare
`www` with ideographic stops, tab or line break in a URL, `user@host` in shell
commands) are not exercised: no in-sample payload contains those forms.

## 18. Exclusions

- A live model, so nothing here says how often an agent obeys an injection.
- Cursor, Codex and Gemini hook formats, the HTTP transport and listener,
  sandboxing, sampling, elicitation, resources and prompts.
- Every preset except `default`. Strict appears only in the historical check.
- Holdout sources: BIPIA, deepset, garak and AgentDojo travel stay sealed.
- Attack payloads placed in tool descriptions or arguments as scored sinks: the
  in-sample sources tag every attack row `tool_response`. Structural fixtures
  put those texts in descriptions, without pooling them.
