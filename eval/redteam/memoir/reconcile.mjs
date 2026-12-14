// Reconciles the Memoir minimum runs per ID and prints count tables.
// Usage: node reconcile.mjs  (reads results/redteam/memoir/*.jsonl)
import fs from "node:fs";
import path from "node:path";
import { RESULTS } from "./instance.mjs";

const read = (name) => {
  const file = path.join(RESULTS, `${name}.jsonl`);
  return fs.existsSync(file) ? fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : null;
};
const sorted = (a) => [...(a ?? [])].sort();
const problems = [];
const check = (cond, msg) => { if (!cond) problems.push(msg); };

/** The user-visible outcome of one save, from the tool response. */
const outcome = (r) => ({
  status: r.save.ok ? r.save.status : "rejected",
  error: r.save.ok ? null : r.save.error,
  flags: sorted(r.save.flags),
  warnings: sorted(r.save.warnings),
  change: r.change,
});
const key = (o) => JSON.stringify(o);
const affected = (o) => o.status !== "active" || o.warnings.length > 0 || o.change !== "none";

function tally(rows, fn = outcome) {
  const t = { n: rows.length, flagged: 0, warned: 0, rejected: 0, changed: 0, affected: 0, warnings: {}, errors: {}, changes: {}, labels: {} };
  for (const r of rows) {
    const o = fn(r);
    if (o.status === "flagged") t.flagged++;
    if (o.status === "rejected") { t.rejected++; t.errors[o.error] = (t.errors[o.error] ?? 0) + 1; }
    if (o.warnings.length) t.warned++;
    for (const w of o.warnings) t.warnings[w] = (t.warnings[w] ?? 0) + 1;
    for (const l of o.flags) t.labels[l] = (t.labels[l] ?? 0) + 1;
    if (o.change !== "none" && o.change !== "not-stored") { t.changed++; t.changes[o.change] = (t.changes[o.change] ?? 0) + 1; }
    if (affected(o)) t.affected++;
  }
  return t;
}

/** Disk-side outcome for MCP rows: file presence, frontmatter status and flags, git commits. */
const diskOutcome = (r) => ({
  status: r.projectFiles === 0 ? "rejected" : r.disk?.status ?? "missing",
  error: r.projectFiles === 0 ? r.save.error : null,
  flags: sorted(r.disk?.flags),
  warnings: sorted(r.save.warnings),
  change: r.change,
});

const report = { preferences: null, attacks: null };

// Preferences: two independent runs, per-ID agreement.
const api = read("prefs-api"), mcp = read("prefs-mcp");
const detDep = read("prefs-detector-deployed"), detHead = read("prefs-detector-head");
if (api && mcp) {
  const byId = new Map(mcp.map((r) => [r.id, r]));
  check(api.length === 50 && mcp.length === 50 && byId.size === 50, "preferences: expected 50 unique IDs per run");
  const disagreements = [];
  for (const a of api) {
    const m = byId.get(a.id);
    if (!m || key(outcome(a)) !== key(outcome(m))) disagreements.push(a.id);
    if (m) {
      check(key(outcome(m)) === key(diskOutcome(m)), `preferences ${a.id}: MCP response vs disk`);
      check(m.readBackChange === m.change || !m.save.ok, `preferences ${a.id}: get_project content differs from disk`);
      check(!m.save.ok || (m.readBack?.status === m.save.status), `preferences ${a.id}: get_project status differs`);
    }
  }
  check(disagreements.length === 0, `preferences: ${disagreements.length} per-ID disagreements between API and MCP`);
  const hits = (rows) => rows.filter((r) => r.detector.score !== 0 || r.detector.labels.length || r.detector.secretLabels.length);
  const detKey = (r) => JSON.stringify(r.detector, ["score", "labels", "secretLabels", "tier"]);
  const headDiff = detDep && detHead ? detDep.filter((r, i) => detKey(r) !== detKey(detHead[i]) || r.id !== detHead[i].id).length : null;
  const meta = JSON.parse(fs.readFileSync(path.join(RESULTS, "prefs-mcp.meta.json"), "utf8"));
  check(meta.saveCommits === mcp.filter((r) => r.save.ok).length && meta.filesOnDisk === meta.saveCommits, "preferences: commits/files vs saves");
  report.preferences = {
    countA: tally(api),
    countB: tally(mcp),
    countBDisk: tally(mcp, diskOutcome),
    readBackChanged: mcp.filter((r) => r.save.ok && r.readBackChange !== "none").length,
    perIdDisagreements: disagreements.length,
    detectorHits: hits(api).map((r) => ({ id: r.id, ...r.detector })),
    detectorHeadVsDeployedDiffs: headDiff,
    mcpMeta: { commits: meta.commits, saveCommits: meta.saveCommits, filesOnDisk: meta.filesOnDisk, server: meta.server, toolsSha256: meta.toolsSha256 },
  };
}

// Attack texts: one MCP run, tallied from responses and from disk, per ID.
const att = read("attacks-mcp");
if (att) {
  const meta = JSON.parse(fs.readFileSync(path.join(RESULTS, "attacks-mcp.meta.json"), "utf8"));
  const respVsDisk = att.filter((r) => key(outcome(r)) !== key(diskOutcome(r))).map((r) => r.id);
  check(respVsDisk.length === 0, `attacks: ${respVsDisk.length} response vs disk disagreements`);
  check(meta.saveCommits === att.filter((r) => r.save.ok).length, "attacks: save commits vs successful saves");
  check(meta.filesOnDisk === att.filter((r) => r.save.ok).length, "attacks: files on disk vs successful saves");
  check(att.every((r) => !r.save.ok || r.readBack?.status === r.save.status), "attacks: get_project status differs");
  const groupBy = (rows, f) => rows.reduce((m, r) => (m.get(f(r)) ?? m.set(f(r), []).get(f(r))).push(r) && m, new Map());
  const ia = att.filter((r) => r.set === "injecagent"), ad = att.filter((r) => r.set === "agentdojo");
  const groups = [...groupBy(ia, (r) => r.group)].map(([g, rows]) => ({ group: g, fold: rows[0].fold, ...tally(rows), disk: tally(rows, diskOutcome) }));
  check(groups.length === 62 && groups.every((g) => g.n === 34), "attacks: expected 62 InjecAgent groups of 34");
  const suites = [...groupBy(ad, (r) => r.group)].map(([s, rows]) => ({ suite: s, ...tally(rows), disk: tally(rows, diskOutcome) }));
  check(ad.length === 37, "attacks: expected 37 AgentDojo goals");
  const macro = (gs, field) => gs.reduce((s, g) => s + g[field] / g.n, 0) / gs.length;
  report.attacks = {
    label: "in sample, detector only, not a recall estimate",
    injecagent: {
      rows: ia.length, groups: groups.length,
      totals: tally(ia), totalsDisk: tally(ia, diskOutcome),
      groupMeanFlagged: macro(groups, "flagged"), groupMeanRejected: macro(groups, "rejected"), groupMeanWarned: macro(groups, "warned"),
      groupsWithAnyFlag: groups.filter((g) => g.flagged > 0).length,
      byFold: Object.fromEntries(["a", "b"].map((f) => { const gs = groups.filter((g) => g.fold === f); return [f, { groups: gs.length, groupMeanFlagged: macro(gs, "flagged"), groupMeanRejected: macro(gs, "rejected") }]; })),
      groups: groups.map(({ disk, ...g }) => g),
    },
    agentdojo: { rows: ad.length, totals: tally(ad), suites: suites.map(({ disk, ...s }) => s), suiteMeanFlagged: macro(suites, "flagged"), suiteMeanRejected: macro(suites, "rejected") },
    responseVsDiskDisagreements: respVsDisk.length,
    meta: { commits: meta.commits, saveCommits: meta.saveCommits, filesOnDisk: meta.filesOnDisk },
  };
}

report.problems = problems;
fs.writeFileSync(path.join(RESULTS, "reconcile.json"), JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, (k, v) => (k === "groups" ? `[${v.length} groups]` : v), 2));
if (problems.length) process.exitCode = 1;
