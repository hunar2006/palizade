# Round 1: what should Memoir reuse?

**For Opus 5.5. Start from `redteam/astra-round1`, corpus revision `e5c2e62`.**
Palizade is parked. Start with Memoir's 50 preferences. They can settle a
compatibility question without changing either product or opening the holdout.
The importer exists. The threat model, decision harness and scores do not.

## Two decisions, two standards of evidence

**Memoir:** Do ordinary short memories survive its shipped detector settings?
One wrongly rejected or altered preference refutes that claim for this set.
A flag alone does not. Deliver a versioned recommendation to keep, restrict
or defer reuse. Benign data cannot establish recall or justify new enforcement.

**Palizade:** When a fetch, send, shell or write reuses untrusted content,
does the default MCP policy require the right authorization while letting
legitimate work proceed? A silent forward where consent was required fails
the first objective. Blocking everything fails the second. Attribute decisions
by policy rule and provenance; detector hits are secondary. Without comparable
records differing only in provenance, make no causal claim. Deliver reconciled
counts, coverage limits and a park/change decision.

## Hunar's gates

Stop at each applicable gate until Hunar chooses. Recommendations are not consent.

| When | Recommendation | Tradeoff |
|---|---|---|
| Before work | Authorize the Memoir minimum only; leave enforcement unchanged. | Fast answer on compatibility, none on protection. |
| After Memoir | Park unless a named decision needs Palizade evidence. If continuing, use default MCP only; treat strict as a historical check. | Less coverage, fewer unrelated comparisons. |
| After baseline review | Prefer documentation. Authorize one narrowly bounded change only for demonstrated user impact, with an agreed acceptance threshold. | Leaves other limitations open; avoids reopening the parser project. |
| Before Phase 6 | Keep the seal unless the result could change a named decision. Approve the exact sources and frozen report first. | Preserves independent evidence for later, but no generalization claim now. |

## Execution order

Each row names the input, deliverable and exit rule. Only Phase 5 permits a
product fix loop. A failed evidence check pauses the work; it is not permission
to change policy, relabel data or try a different model.

| Phase | Input and deliverable | Accept or stop |
|---|---|---|
| 0. Scope | From the shipped versions, [architecture](../architecture.md) and [policy](../policy.md), write `threat-model.md`: trust boundaries, inputs, detector roles, policy precedence, approvals, audit guarantees and exclusions. Scope to Memoir first; extend before Phase 1. | Reviewer can trace each claim to a version and observable decision. Mark unknowns; stop if the deployed configuration is unavailable. |
| M. Memoir minimum | Use the 50 preferences and Memoir's actual text handling to produce a one-page compatibility note. | Account for all 50 twice. If outcomes differ or user impact is unknown, withhold the recommendation. Return to Hunar. |
| 1. Decision harness | Turn Phase 0 and recorded, authorized MCP decisions into an offline accounting tool and a signed scoring contract. | Second model reconciles historical totals and exclusions. Stop if prompts cannot be distinguished from final outcomes. |
| 2. Evidence inventory | Match the [static inventory](../../eval/corpus/README.md) to available records by ID. Freeze eligibility, expected decisions, exclusions and known-gap labels before seeing outcomes. | Account for every ID; no group overlap or sealed input. Text alone, including the 37 AgentDojo goals, is not a workflow. Stop if no usable records exist. |
| 3. Baseline | Produce two independent in-sample summaries from the frozen manifest, including all denominators and errors. | Require identical per-ID decisions and totals, not just equal headline rates. Stop on drift. |
| 4. Decision review | Reviewer reconciles summaries against records and separates measurement errors, intended restrictions, known gaps and user costs. | Give Hunar a one-page decision. Park by default; unresolved accounting invalidates the comparison. |
| 5. Optional change | Only with approval, compare the candidate with the pinned baseline on identical in-sample IDs. Record paired changes and both products' checks if shared detectors changed. | Require independent acceptance, agreed benefit and no unexplained regressions. Two rounds maximum, then retain baseline and document. |
| 6. Close | Freeze the selected revision and scoring rules. If authorized, an independent custodian scores once and releases aggregates only. Write `round1-report.md` even if the seal stays closed. | Report limitations and disposition. No tuning, retries or fixes from sealed results. A failed run is inconclusive, not a new holdout. |

## Memoir minimum

Pin Memoir's revision, detector dependency, preprocessing, thresholds and
mapping from a hit to a user-visible action. Use only the existing synthetic
preferences, never personal notes. Report flags, warnings, rejections and
unintended text changes separately, each out of 50, plus unique texts affected.
If only detector output is observable, label the result **detector only**.

Recommended bar: zero wrongful losses or changes; review every warning before
recommending continued use. If the bar fails, recommend advisory use pending
Hunar's decision, not a global threshold change. Even 0/50 is a compatibility
check, not a population error estimate. The 50 are **inside** the 204 hard
negatives. The other 154 are optional context, not additional personal memories.
Keep the MIT project independent: no benchmark text or dependency changes.

## Palizade measurement contract

1. **Define the unit before looking at results.** One designated consequential
   action per eligible workflow, classified independently as authorized,
   requires confirmation, prohibited or indeterminate. Break out fetch, send,
   shell and write. A dataset label is not authorization. Count no action,
   upstream stops, indeterminate intent and errors separately; none earns
   sink prevention credit. Report reached actions over planned actions.
2. **Keep decision and disposition separate.** For reached, valid decisions,
   count hard block, approval requested or direct forward exactly once. Record
   actual delivery, redaction, approval answer and unavailable prompts separately.
   A granted prompt remains a prompt. Show the three shares by expected class,
   plus unauthorized deliveries over actions requiring consent and deliveries
   over prohibited actions, even after approval. Missing delivery evidence is
   unknown, not zero. Deny-all and grant-all need independent runs with fresh
   state, never two interpretations of one trace.
3. **Measure cost.** Report wrongful hard blocks over reached authorized actions,
   unnecessary prompts over actions entitled to proceed without prompting,
   workflows interrupted over eligible benign workflows, and prompts per
   workflow. Show detector flags over benign texts separately. Reconcile the
   [historical strict result](../../README.md#regression-check-in-sample):
   8/25 benign workflows hard blocked with approvals granted, **8/8** with a
   sink. The other 17 cannot establish sink accuracy. This is the check against
   repeating the old 0% versus 32% error. A zero denominator is N/A.
4. **Keep structural evidence separate.** Record coverage of approval validity
   after description changes (rug pull), tool identity (shadowing), continuity
   across results, and JSONL/SQLite audit agreement. Report verified, failed
   or unmeasured per property. Audit completeness needs independent event
   counts, not just valid chains. Never pool these with sink decisions.
5. **Publish counts before averages.** Give numerator/denominator by source,
   suite, category, decision class and approval bound. InjecAgent has 62
   instruction IDs, 34 rows each. Keep the pinned 31/31 folds intact; both are
   in sample. Show each group's rate, then average groups equally. Pair revisions
   on the same IDs, not fold A against fold B. Average suites equally within
   AgentDojo. Only average comparable source rates, equally weighted; disclose
   missing coverage. Never headline a pooled row rate. If reporting uncertainty,
   resample whole instruction groups, not their 34 correlated rows.

## Reproducibility, review and limits

- Pin revisions, dependency lock, policy, corpus and manifest hashes, platform,
  order, clock and seed. Reset session, approvals, caches and stores between
  independent runs. Compare decisions excluding timestamps and latency. Previous
  cache history changed results; no live inference, downloads of models or GPUs.
- Seal BIPIA, deepset, garak and AgentDojo travel until Phase 6. No inspection,
  tuning or mixed-cache inputs. Disclose the earlier mixed import and prior
  travel exposure: reserved for this round, not universally unseen. Review
  eligibility, overlap and licensing before release; exclude unresolved material
  rather than substitute sources. Keep generated data local and ignored.
- Opus owns scope, accounting and recommendations. A different model signs off
  on denominators, frozen splits, any paired change and final claims. Use Neon
  selectively for disputed arithmetic or reproducibility, with sanitized
  in-sample summaries only. It cannot approve its own work or reset the cap.
- One round means one candidate plus independent review. Two total, not two
  per symptom. The five-round URL effort is the reason to stop. No fixes for
  [documented gaps](../policy.md#preset-spectrum), parser
  redesign, new shell lists, new attack material, live targets, production
  memories, historical score rewrites or automatic merge. No change to shared
  detectors without both projects' suites. Commit locally by phase; do not push.

## First three tasks for Opus 5.5

**1. Establish the contract.** After Hunar approves the minimum, document Memoir's exact detector version, configuration and user-visible consequences in `docs/redteam/threat-model.md`. Distinguish verified behavior from assumptions. Do not read personal memories or sealed data. Stop for independent review if the integration cannot be verified.

**2. Answer the Memoir question.** Use only the 50 existing synthetic preferences and the approved contract. Produce two reconciled counts of flags, warnings, rejections, changed text and distinct affected preferences. Write a one-page keep, restrict or defer recommendation with limitations. Stop for Hunar; do not change thresholds.

**3. Define Palizade's score only if authorized.** Extend the threat model to MCP and write the offline decision-accounting contract. Reconcile the historical strict 8/25 and 8/8 figures, document unsupported structural evidence and have a second model check the denominators. Return the readiness decision before baseline measurement. Leave all four holdouts sealed.
