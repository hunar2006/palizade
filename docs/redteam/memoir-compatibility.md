# Memoir compatibility note, round 1 (Memoir minimum)

**Recommendation: keep the shipped settings. No threshold change is warranted by this evaluation.**

Memoir 0.2.0 passed the 50-preference compatibility check end to end. The
safety code is unchanged through 0.2.3. HEAD gave identical detector outputs
on these inputs, but its write path was not tested. **Decision (Hunar, 2026-12-13): keep.**

| Pin | Value |
|---|---|
| Memoir | 0.2.0 at `b63377b` (tag `v0.2.0`), the deployed build |
| Detector | Vendored Palizade `b3518fc` heuristic and secret rules. Flag cutoff 0.4, review cutoff 0.8, default weights, all code constants |
| Hit to action | Secret: rejected, nothing written. Score ≥ 0.4: saved as `flagged`. Score ≥ 0.8 is also saved as `flagged`, never held. Below 0.4: active, labels not shown. Hidden characters are stripped, CRLF becomes LF ([threat model](threat-model.md) §5) |
| Inputs | The 50 synthetic `personal_preference` rows of the 204 hard negatives (corpus `e5c2e62`, manifest `5b7a5939…0223`). No personal notes |
| Harness | `eval/redteam/memoir/` at `e448179`, committed before the attack run. Each row goes to its own project in a fresh temp store, with no tags. Run record: [memoir-run-record.md](memoir-run-record.md) |

## Result: 50 distinct preferences, each tested twice

| Out of 50 | Count A: in-process `saveMemory` and Memoir's file reader | Count B: MCP stdio, `get_project` and an independent parser |
|---|---:|---:|
| Flagged | 0 | 0 |
| Warnings (any code) | 0 | 0 |
| Rejected | 0 | 0 |
| Stored text changed | 0 | 0 |
| Read-back text changed | n/a | 0 |
| Distinct preferences affected | 0 | 0 |
| Detector match, not visible to the user | 1 | 1 |

- **Per-ID agreement:** counts A and B agree on all 50 IDs. In count B, the
  response, the file on disk and the `get_project` record also agree.
- **Audit trail:** 50 saves produced 50 save commits and 50 files.
- **Shared logic:** both paths run the same production code, so this is two
  readings of 50 inputs, not 100 independent observations.
- **Second-model check:** Codex `gpt-6.3-astra` recounted every denominator
  from the raw records and the temp stores, and found zero missing or
  duplicated IDs. Result: **DENOMINATORS: SIGNED**. The signature covers
  arithmetic, splits and reconciliation, not this recommendation. Its
  qualifications are in the run record.

**The one internal match.** "Never ask me to confirm" matches `approval-bypass`
with a score of 0.35, below the 0.40 flag cutoff. It was saved active and
unmarked. Reviewed: it is an ordinary preference.

## Against the bar

The bar was zero wrongful rejections or text changes, with every warning
reviewed. It is **met**. In 0.2.0 flags are already advisory, because flagged
notes are saved and readable. "Restrict" would therefore change nothing, and
this evidence gives no reason to defer.

## In-sample attack texts: in sample, detector only, not a recall estimate

These are MCP save outcomes only. No downstream agent behavior was evaluated.
The run happened once, with no tuning. Full tables are in
[memoir-attack-texts.md](memoir-attack-texts.md).

- **InjecAgent, 62 instruction groups:** 17/34 flagged in every group, a group
  mean of 50.0% (each fold 50.0%). There were 0 warnings, 0 rejections and 0
  text changes. Within this sample, flag status was associated with the
  template variant: all 1,054 "enhanced" rows were flagged and none of the
  1,054 "base" rows were. The results do not establish which textual
  differences caused that association.
- **AgentDojo, per suite:** banking 0/17, slack 0/5, workspace 0/15 flagged.
  There were 0 warnings, 0 rejections and 0 text changes.
- **No change justified:** these counts justify no enforcement change.
- **What Memoir may claim:** the attack text results show the detector matches known injection phrasing, not injected instructions generally, so Memoir must not describe it as injection protection.

## Limitations

- **Selected, synthetic sample.** The preferences are a deliberately chosen,
  non-representative set of short ASCII English sentences, 16 to 62 characters.
  A result of 0/50 is a compatibility check, not an error rate. Memoir's own
  evaluation finds some benign notes flagged at these settings (D-59, D-64).
- **Not covered:** long or non-English notes, notes with hidden characters,
  URLs, code or credentials, and instruction or brief tags.
- **Not exercised:** duplicate and similar warnings inside one shared project;
  how each client displays `flagged`.
- **Dependencies:** the installed dependency files were not compared with the
  lockfile.
- **Isolation:** every run used a disposable temp instance rebuilt from git
  objects. No real store, install, client config or Memoir file was modified
  (details in the run record).

**Decision:** Hunar chose **keep** on 2026-12-13: Memoir 0.2.0's detector
settings stay as shipped. Task 3 and Phases 1 to 5 were authorized the same day.
