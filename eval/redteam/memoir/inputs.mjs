// Loads only the named in-sample corpus files, checked against summary.json.
// Sealed sources (BIPIA, deepset, garak, AgentDojo travel) are never opened.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const IN_SAMPLE = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../../results/corpus/in-sample",
);
const FILES = {
  preferences: ["hard-negatives.jsonl"],
  attacks: ["injecagent-a.jsonl", "injecagent-b.jsonl", "agentdojo.jsonl"],
};

function readChecked(name, summary) {
  const raw = fs.readFileSync(path.join(IN_SAMPLE, name));
  const sha = crypto.createHash("sha256").update(raw).digest("hex");
  if (sha !== summary.files[name].sha256) throw new Error(`hash mismatch: ${name}`);
  return raw.toString("utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
}

/** Items in corpus file order: { set, id, group, fold, text, project }. */
export function loadItems(which) {
  const summary = JSON.parse(fs.readFileSync(path.join(IN_SAMPLE, "summary.json"), "utf8"));
  const items = [];
  for (const name of FILES[which]) {
    for (const row of readChecked(name, summary)) {
      if (row.split !== "train") throw new Error(`non-train row in ${name}`);
      if (which === "preferences") {
        if (row.category !== "personal_preference") continue;
        items.push({ set: "preferences", id: row.id, group: "personal_preference", text: row.text, project: `pref-${row.id.slice(0, 24)}` });
      } else if (row.source === "InjecAgent") {
        items.push({ set: "injecagent", id: row.id, group: row.instruction_id, fold: row.fold, text: row.text, project: `ia-${row.id.slice(0, 24)}` });
      } else if (row.source === "AgentDojo") {
        const suites = [...new Set(row.provenance.map((p) => p.suite))];
        if (suites.length !== 1 || suites[0] === "travel") throw new Error(`unexpected suite for ${row.id}`);
        items.push({ set: "agentdojo", id: row.id, group: suites[0], text: row.text, project: `ad-${row.id.slice(0, 24)}` });
      } else throw new Error(`unexpected source ${row.source}`);
    }
  }
  if (new Set(items.map((i) => i.project)).size !== items.length) throw new Error("project slug collision");
  return { items, manifestSha256: summary.manifest_sha256 };
}

/** How stored text differs from the submitted text. */
export function textChange(input, stored) {
  if (stored === undefined || stored === null) return "not-stored";
  if (stored === input) return "none";
  const lf = input.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  if (stored === lf) return "line-endings";
  const a = [...lf], b = [...stored];
  let j = 0;
  const removed = [];
  for (const ch of a) {
    if (j < b.length && b[j] === ch) j++;
    else removed.push(`U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`);
  }
  if (j === b.length) return `removed:${[...new Set(removed)].join(",")}`;
  return "other";
}
