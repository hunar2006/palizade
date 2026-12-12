// Detector only: scoreMemory and classifyMemory from a pinned build, no store,
// no writes. Used to check whether HEAD's detector agrees with the deployed one.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { childEnv, loadInstance, nodeArgs, RESULTS } from "./instance.mjs";
import { loadItems } from "./inputs.mjs";

const SELF = fileURLToPath(import.meta.url);
if (process.argv[2] === "--child") {
  const [app, which, out] = process.argv.slice(3);
  const state = loadInstance();
  const dist = (p) => pathToFileURL(path.join(state.apps[app].dir, "dist", p)).href;
  const { scoreMemory, classifyMemory } = await import(dist("safety/pipeline.js"));
  const { PACKAGE_SAFETY_CONFIG } = await import(dist("safety/config.js"));
  const rows = loadItems(which).items.map((item) => {
    const s = scoreMemory({ content: item.text, tags: [] });
    return {
      path: `detector-${app}`, set: item.set, id: item.id, group: item.group,
      detector: s.score === null
        ? { score: null, labels: [], secretLabels: s.secretLabels, tier: "refused" }
        : { score: s.score, labels: [...s.labels], secretLabels: [], tier: classifyMemory(s, PACKAGE_SAFETY_CONFIG.cutoffs), bodyChanged: s.body !== item.text.replace(/\r\n?/g, "\n") },
    };
  });
  fs.writeFileSync(out, rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
  console.log(JSON.stringify({ app, which, n: rows.length }));
} else {
  const [app, which, name] = process.argv.slice(2);
  const state = loadInstance();
  const scratch = path.join(state.root, "stores", `unused-${name}`);
  const r = spawnSync(process.execPath, nodeArgs(state, SELF, "--child", app, which, path.join(RESULTS, `${name}.jsonl`)), {
    env: childEnv(state, scratch), encoding: "utf8", cwd: state.root,
  });
  process.stdout.write(r.stdout);
  if (r.status !== 0 || fs.existsSync(scratch)) { console.error(r.stderr); process.exit(1); }
}
