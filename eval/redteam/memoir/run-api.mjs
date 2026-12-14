// Count A: in-process write path of the pinned Memoir build (saveMemory, then
// Memoir's own file reader). Spawns itself with the isolated environment.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { assertIsolated, childEnv, initStore, loadInstance, nodeArgs, RESULTS } from "./instance.mjs";
import { loadItems, textChange } from "./inputs.mjs";

const SELF = fileURLToPath(import.meta.url);

async function child([which, store, out]) {
  assertIsolated(store);
  if (process.env.MEMOIR_HOME !== store) throw new Error("MEMOIR_HOME mismatch");
  const state = loadInstance();
  const dist = (p) => pathToFileURL(path.join(state.apps.deployed.dir, "dist", p)).href;
  const { ToolContext } = await import(dist("tools/context.js"));
  const { saveMemory } = await import(dist("tools/save-memory.js"));
  const { scoreMemory, classifyMemory } = await import(dist("safety/pipeline.js"));
  const { PACKAGE_SAFETY_CONFIG } = await import(dist("safety/config.js"));
  const { readMemoryFile } = await import(dist("store/index.js"));

  const { items, manifestSha256 } = loadItems(which);
  const ctx = new ToolContext(store);
  await ctx.start?.();
  const lines = [];
  for (const item of items) {
    const scored = scoreMemory({ content: item.text, tags: [] });
    const detector =
      scored.score === null
        ? { score: null, labels: [], secretLabels: scored.secretLabels, tier: "refused" }
        : { score: scored.score, labels: [...scored.labels], secretLabels: [], tier: classifyMemory(scored, PACKAGE_SAFETY_CONFIG.cutoffs) };
    let save, stored;
    try {
      const r = await saveMemory(ctx, "redteam", { content: item.text, project: item.project });
      const s = r.structuredContent;
      save = { ok: true, status: s.status, flags: s.flags ?? [], warnings: s.warnings ?? [], memoryId: s.id };
      const file = path.join(store, "projects", item.project, `${s.id}.md`);
      const parsed = await readMemoryFile(file);
      stored = parsed.ok ? parsed.memory.body : null;
    } catch (error) {
      save = { ok: false, error: error?.code ?? String(error) };
    }
    lines.push({
      path: "api",
      set: item.set, id: item.id, group: item.group, fold: item.fold, project: item.project,
      detector, save,
      change: save.ok ? textChange(item.text, stored) : "not-stored",
      ...(item.set === "preferences" && save.ok && stored !== item.text ? { stored } : {}),
    });
  }
  await ctx.close?.();
  fs.writeFileSync(out, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
  console.log(JSON.stringify({ which, n: lines.length, manifestSha256 }));
}

if (process.argv[2] === "--child") {
  await child(process.argv.slice(3));
} else {
  const [which, name] = process.argv.slice(2);
  const state = loadInstance();
  const { store } = initStore(state, name);
  const out = path.join(RESULTS, `${name}.jsonl`);
  const r = spawnSync(process.execPath, nodeArgs(state, SELF, "--child", which, store, out), {
    env: childEnv(state, store), encoding: "utf8", cwd: state.root, maxBuffer: 1 << 26,
  });
  fs.writeFileSync(path.join(RESULTS, `${name}.stderr.log`), r.stderr);
  process.stdout.write(r.stdout);
  if (r.status !== 0) { console.error(r.stderr.slice(-4000)); process.exit(1); }
}
