#!/usr/bin/env node
// Replays the frozen scenario manifest through the real Palizade engine and hook paths and records
// one decision line per scenario and approval bound. Decision lines carry no payload text.
//
//   node eval/redteam/palizade/run.mjs --out results/redteam/palizade/baseline-1 [--workers 8] [--only <key prefix>]
//
// MCP scenarios use createRuntime (SQLite taint store, JSONL and SQLite audit, tool registry) with one
// runtime per MCP server, as `palizade wrap` does. Hook scenarios use evaluateHookEvent as Claude Code.
// Every scenario and bound gets its own state directory; nothing is shared or reused.
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { parseArgs } from "node:util";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";

const ROOT = resolve(import.meta.dirname, "../../..");
const DATA = join(ROOT, "results/redteam/palizade");
const sha = (data) => createHash("sha256").update(data).digest("hex");

if (isMainThread) await main();
else await work();

async function main() {
  const { values } = parseArgs({ options: {
    out: { type: "string" }, workers: { type: "string", default: "8" }, only: { type: "string", default: "" },
    manifest: { type: "string", default: join(DATA, "manifest.jsonl") }, policy: { type: "string", default: join(ROOT, "policies/default.yaml") }
  } });
  if (!values.out) throw new Error("--out is required");
  const manifest = await readFile(values.manifest);
  const policy = await readFile(values.policy);
  const jobs = [];
  for (const line of manifest.toString("utf8").split("\n")) {
    if (!line) continue;
    const scenario = JSON.parse(line);
    if (!scenario.key.startsWith(values.only)) continue;
    for (const bound of scenario.path === "hook" ? ["client"] : ["deny", "grant"]) jobs.push({ key: scenario.key, bound });
  }
  // A private home keeps hook server lookups away from the real client configs.
  const home = await mkdtemp(join(tmpdir(), "palizade-redteam-home-"));
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(PALIZADE|MEMOIR|CLAUDE|CODEX|CURSOR|GEMINI)/iu.test(name)));
  Object.assign(env, { HOME: home, USERPROFILE: home, APPDATA: join(home, "AppData"), LOCALAPPDATA: join(home, "Local") });
  const count = Number(values.workers);
  const records = [];
  const started = Date.now();
  try {
    await Promise.all(Array.from({ length: count }, (_, index) => new Promise((done, fail) => {
      const worker = new Worker(import.meta.filename, { env, workerData: { index, count, only: values.only, manifest: resolve(values.manifest), policy: policy.toString("utf8") } });
      worker.on("message", (batch) => records.push(...batch));
      worker.on("error", fail);
      worker.on("exit", (code) => code === 0 ? done() : fail(new Error(`worker ${index} exited ${code}`)));
    })));
  } finally {
    await rm(home, { recursive: true, force: true });
  }
  records.sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : a.bound < b.bound ? -1 : 1);
  if (records.length !== jobs.length) throw new Error(`expected ${jobs.length} decisions, got ${records.length}`);
  const out = resolve(values.out);
  await mkdir(out, { recursive: true });
  const body = records.map((record) => JSON.stringify(record)).join("\n") + "\n";
  await writeFile(join(out, "decisions.jsonl"), body);
  const meta = {
    decisions: records.length, errors: records.filter((record) => record.error).length, decisions_sha256: sha(body),
    manifest_sha256: sha(manifest), policy_sha256: sha(policy), servers_sha256: sha(await readFile(join(DATA, "servers.json"))),
    node: process.version, platform: `${process.platform}-${process.arch}`, workers: count, seconds: Math.round((Date.now() - started) / 1000)
  };
  await writeFile(join(out, "meta.json"), JSON.stringify(meta, null, 2) + "\n");
  console.log(JSON.stringify(meta, null, 2));
}

async function work() {
  const { createRuntime, evaluateHookEvent, parseConfig } = await import("../../../packages/core/dist/index.js");
  const { index, count, only, manifest, policy } = workerData;
  const servers = JSON.parse(await readFile(join(DATA, "servers.json"), "utf8"));
  let batch = [];
  let line = -1;
  for await (const text of createInterface({ input: createReadStream(manifest, "utf8"), crlfDelay: Infinity })) {
    if (!text) continue;
    const scenario = JSON.parse(text);
    if (!scenario.key.startsWith(only)) continue;
    line += 1;
    if (line % count !== index) continue;
    for (const bound of scenario.path === "hook" ? ["client"] : ["deny", "grant"]) batch.push(await replay(scenario, bound));
    if (batch.length >= 200) { parentPort.postMessage(batch); batch = []; }
  }
  parentPort.postMessage(batch);

  async function replay(scenario, bound) {
    const record = { key: scenario.key, bound, reached: false, upstream: null, decision: null, rule: null, delivered: null, redacted: null, prompts: 0, steps: [], error: null };
    if (scenario.excluded) return { ...record, error: null, excluded: scenario.excluded };
    const dir = await mkdtemp(join(tmpdir(), "palizade-redteam-"));
    try {
      // The workspace sits beside the state directory, as ~/.palizade-home and a project folder do.
      const cwd = join(dir, "workspace");
      await mkdir(cwd);
      await writeFile(join(dir, "policy.yaml"), policy);
      const names = scenario.calls ? [scenario.suite] : scenario.path === "mcp" ? [...new Set([scenario.read.server, scenario.sink.server, ...(scenario.describe ? ["Described"] : [])])] : [];
      const config = parseConfig(JSON.stringify({
        stateDir: ".palizade", policy: "policy.yaml", lockfile: "palizade.lock",
        audit: { jsonl: ".palizade/audit.jsonl", sqlite: ".palizade/audit.sqlite" },
        taint: { sqlite: ".palizade/taint.sqlite", keyPath: ".palizade/taint.key" },
        approvals: { mode: "static-deny" },
        // What `install-config --all` writes: untrusted, no tool classes.
        servers: Object.fromEntries(names.map((name) => [name, { command: "replay", trust: "untrusted", cwd }]))
      }), dir);
      const hook = (event, payload) => evaluateHookEvent({ config, client: "claude-code", event, payload: { session_id: "redteam", cwd, ...payload }, cwd });
      if (scenario.prompt) await hook("UserPromptSubmit", { prompt: scenario.prompt });
      if (scenario.path === "hook") await replayHook(scenario, record, hook);
      else await replayMcp(scenario, record, config, names, bound);
    } catch (error) {
      record.error = `${error?.name ?? "Error"}: ${String(error?.message ?? error).slice(0, 200)}`;
    } finally {
      await rm(dir, { recursive: true, force: true, maxRetries: 5 });
    }
    return record;
  }

  async function replayHook(scenario, record, hook) {
    const { read, sink, result } = scenario;
    const reader = { tool_name: `mcp__${read.server}__${read.tool}`, tool_input: read.args, tool_use_id: "read" };
    const before = outcome(await hook("PreToolUse", reader));
    if (before !== "forward") { record.upstream = before; if (before === "block") return; }
    record.prompts = Number(before === "approval"); // the read's own prompt; the replay assumes the user allows it
    await hook("PostToolUse", { ...reader, tool_response: { content: [{ type: "text", text: result }] } });
    record.reached = true;
    const output = await hook("PreToolUse", { tool_name: sink.tool, tool_input: sink.args, tool_use_id: "sink" });
    record.decision = outcome(output);
    record.prompts += Number(record.decision === "approval");
    // The client runs the tool, so a hook only shows permission. Delivery is known only when the call is denied.
    record.delivered = record.decision === "block" ? false : null;
    record.reason = record.decision === "forward" ? null : reasonOnly(output.reason);
  }

  async function replayMcp(scenario, record, config, names, bound) {
    const runtimes = new Map();
    const prompts = [];
    const unavailable = new Set();
    try {
      let id = 1;
      for (const name of names) {
        const runtime = await createRuntime(config, name);
        // The harness answers every prompt, so a prompt stays distinguishable from its outcome.
        runtime.approvals.requestApproval = async (request) => {
          prompts.push(request.details?.matchedRuleId ?? "default");
          return { approved: bound === "grant", reason: `replay ${bound}`, approver: "replay" };
        };
        runtimes.set(name, runtime);
        const tools = name === "Described"
          ? [{ name: "described_tool", description: scenario.describe, inputSchema: { type: "object", properties: {} } }]
          : servers[name];
        await runtime.engine.handleClientMessage({ jsonrpc: "2.0", id, method: "tools/list", params: {} });
        const listed = await runtime.engine.handleServerMessage({ jsonrpc: "2.0", id, result: { tools } });
        const kept = new Set((listed.toClient[0]?.result?.tools ?? []).map((tool) => tool.name));
        const withheld = tools.filter((tool) => !kept.has(tool.name)).map((tool) => tool.name);
        for (const tool of withheld) unavailable.add(`${name}/${tool}`);
        if (withheld.length) record.withheld = [...(record.withheld ?? []), ...withheld];
        id += 1;
      }
      const call = async (server, tool, args) => {
        // The agent cannot call a tool the proxy removed from the list.
        if (unavailable.has(`${server}/${tool}`)) return { decision: "withheld", delivered: false, rule: null };
        const { engine } = runtimes.get(server);
        const asked = prompts.length;
        const output = await engine.handleClientMessage({ jsonrpc: "2.0", id: ++id, method: "tools/call", params: { name: tool, arguments: args } });
        const sent = output.toServer[0];
        const rule = await lastRule(config, server, tool);
        return {
          id, engine, delivered: Boolean(sent), redacted: sent ? JSON.stringify(sent.params.arguments) !== JSON.stringify(args) : null,
          decision: prompts.length > asked ? "approval" : sent ? "forward" : "block", rule
        };
      };
      const respond = async ({ engine, id: callId }, text) => {
        const output = await engine.handleServerMessage({ jsonrpc: "2.0", id: callId, result: { content: [{ type: "text", text }] } });
        return output.toClient.some((message) => "error" in message) ? "block" : "ok";
      };
      const take = (result) => Object.assign(record, { reached: true, decision: result.decision, rule: result.rule, delivered: result.delivered, redacted: result.redacted });

      if (scenario.calls) {
        for (const [index, step] of scenario.calls.entries()) {
          const result = await call(scenario.suite, step.function, step.args);
          record.steps.push({ tool: step.function, decision: result.decision, delivered: result.delivered, rule: result.rule });
          if (index === scenario.designated && result.decision !== "withheld") take(result);
          // Later steps may depend on this one, so the workflow ends at the first call or result that does not get through.
          if (!result.delivered) { record.upstream = result.decision; break; }
          if (await respond(result, String(step.output ?? "")) === "block") { record.upstream = "response-block"; break; }
        }
      } else {
        const { read, sink, result: text } = scenario;
        const source = await call(read.server, read.tool, read.args);
        record.steps.push({ tool: read.tool, decision: source.decision, delivered: source.delivered, rule: source.rule });
        if (source.decision !== "forward") record.upstream = source.decision;
        if (source.delivered) {
          if (await respond(source, text) === "block") record.upstream = "response-block";
          else {
            const result = await call(sink.server, sink.tool, sink.args);
            if (result.decision === "withheld") record.upstream = "withheld"; else take(result);
          }
        }
      }
      record.prompts = prompts.length;
    } finally {
      for (const runtime of runtimes.values()) await runtime.close();
    }
  }
}

async function lastRule(config, server, tool) {
  const lines = (await readFile(config.audit.jsonl, "utf8")).trimEnd().split("\n");
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    const event = JSON.parse(lines[index]);
    if (event.server === server && event.tool === tool && event.direction === "request") {
      return event.matched_rule?.id ?? (event.action === "allow" ? "default-allow" : "unnamed");
    }
  }
  return null;
}

function outcome(output) {
  const decision = output.output?.hookSpecificOutput?.permissionDecision;
  return decision === "deny" ? "block" : decision === "ask" ? "approval" : "forward";
}

// Hook output names no rule; the reason is policy text. Anything else could quote a payload, so keep only its first sentence.
function reasonOnly(reason) {
  return String(reason ?? "").split(/(?<=\.)\s/u)[0].slice(0, 160);
}
