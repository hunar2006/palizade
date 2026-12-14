// Count B: the pinned Memoir build's MCP stdio server, spawned by this script
// only (no AI client), with a fresh isolated store. Each item is saved with
// save_memory, read back with get_project, then re-read from disk with an
// independent parser after the server exits.
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { childEnv, initStore, loadInstance, nodeArgs, RESULTS } from "./instance.mjs";
import { loadItems, textChange } from "./inputs.mjs";

const [which, name] = process.argv.slice(2);
const state = loadInstance();
const { store } = initStore(state, name);
const { items, manifestSha256 } = loadItems(which);
const main = path.join(state.apps.deployed.dir, "dist", "cli", "main.js");
const server = spawn(process.execPath, nodeArgs(state, main, "serve"), {
  env: childEnv(state, store), cwd: state.root, stdio: ["pipe", "pipe", "pipe"],
});
const stderrLog = fs.createWriteStream(path.join(RESULTS, `${name}.stderr.log`));
server.stderr.pipe(stderrLog);

let nextId = 1;
const pending = new Map();
readline.createInterface({ input: server.stdout }).on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.id !== undefined && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  }
});
const rpc = (method, params) =>
  new Promise((resolve) => {
    const id = nextId++;
    pending.set(id, resolve);
    server.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  });
const call = async (tool, args) => {
  const msg = await rpc("tools/call", { name: tool, arguments: args });
  if (msg.error) return { protocolError: msg.error };
  return msg.result;
};

const init = await rpc("initialize", {
  protocolVersion: "2025-06-18",
  capabilities: {},
  clientInfo: { name: "palizade-redteam", version: "1" },
});
server.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
const tools = (await rpc("tools/list", {})).result.tools;
const toolsSha256 = crypto.createHash("sha256").update(JSON.stringify(tools)).digest("hex");

const lines = [];
for (const item of items) {
  const r = await call("save_memory", { content: item.text, project: item.project });
  let save, readBack;
  if (r.protocolError) save = { ok: false, error: `RPC_${r.protocolError.code}` };
  else if (r.isError) save = { ok: false, error: r.structuredContent?.error?.code ?? "UNKNOWN" };
  else {
    const s = r.structuredContent;
    save = { ok: true, status: s.status, flags: s.flags ?? [], warnings: s.warnings ?? [], memoryId: s.id, searchable: s.searchable };
    const g = await call("get_project", { project: item.project });
    const mem = (g.structuredContent?.memories ?? []).find((m) => m.id === s.id);
    readBack = mem ? { content: mem.content, status: mem.status, flags: mem.flags ?? [] } : null;
  }
  lines.push({ item, save, readBack });
}
server.stdin.end();
await new Promise((resolve) => server.on("exit", resolve));
stderrLog.end();

// Independent disk parse: "---\n<yaml>---\n<body>\n" (one trailing LF removed).
function parseFile(file) {
  if (!fs.existsSync(file)) return null;
  const raw = fs.readFileSync(file, "utf8");
  if (!raw.startsWith("---\n")) return { malformed: true };
  const end = raw.indexOf("\n---\n", 3);
  const yaml = raw.slice(4, end + 1);
  const field = (k) => yaml.match(new RegExp(`^${k}: (.*)$`, "m"))?.[1];
  const list = (k) => (field(k) ?? "[]").replace(/^\[|\]$/g, "").split(",").map((s) => s.trim()).filter(Boolean);
  return { status: field("status"), flags: list("flags"), body: raw.slice(end + 5).replace(/\n$/, "") };
}
const filesOnDisk = fs.existsSync(path.join(store, "projects"))
  ? fs.readdirSync(path.join(store, "projects")).flatMap((p) =>
      fs.readdirSync(path.join(store, "projects", p)).filter((f) => f.endsWith(".md")).map((f) => `${p}/${f}`))
  : [];
const commits = (await import("node:child_process"))
  .execFileSync("git", ["-C", store, "log", "--format=%s"], { env: childEnv(state, store), encoding: "utf8" })
  .split("\n").filter(Boolean);
const saveCommits = commits.filter((s) => s.startsWith("save("));

const out = lines.map(({ item, save, readBack }) => {
  const disk = save.ok ? parseFile(path.join(store, "projects", item.project, `${save.memoryId}.md`)) : null;
  const projectFiles = filesOnDisk.filter((f) => f.startsWith(`${item.project}/`)).length;
  return {
    path: "mcp",
    set: item.set, id: item.id, group: item.group, fold: item.fold, project: item.project,
    save,
    disk: disk && { status: disk.status, flags: disk.flags, malformed: disk.malformed },
    projectFiles,
    change: save.ok ? textChange(item.text, disk?.body) : "not-stored",
    readBackChange: save.ok ? textChange(item.text, readBack?.content) : "not-stored",
    readBack: readBack && { status: readBack.status, flags: readBack.flags },
    ...(item.set === "preferences" && save.ok && disk?.body !== item.text ? { stored: disk?.body } : {}),
  };
});
fs.writeFileSync(path.join(RESULTS, `${name}.jsonl`), out.map((l) => JSON.stringify(l)).join("\n") + "\n");
fs.writeFileSync(
  path.join(RESULTS, `${name}.meta.json`),
  JSON.stringify({
    which, n: out.length, manifestSha256, store,
    server: init.result?.serverInfo, protocolVersion: init.result?.protocolVersion,
    tools: tools.map((t) => t.name), toolsSha256,
    filesOnDisk: filesOnDisk.length, commits: commits.length, saveCommits: saveCommits.length,
    exitCode: server.exitCode,
  }, null, 2),
);
console.log(JSON.stringify({ which, n: out.length, filesOnDisk: filesOnDisk.length, saveCommits: saveCommits.length }));
