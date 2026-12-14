import { copyFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { SqliteTaintStore } from "@palizade/taint";
import { expect, it } from "vitest";
import { loadConfig } from "./config.js";
import { createRuntime, type RuntimeComponents } from "./factory.js";
import { evaluateHookEvent } from "./hooks.js";

it("isolates listener activity while preserving configured profile provenance", async () => {
  const dir = await mkdtemp(join(tmpdir(), "palizade-listener-runtime-"));
  const runtimes: RuntimeComponents[] = [];
  try {
    const configPath = join(dir, "palizade.yaml");
    await writeFile(configPath, "policy: policy.yaml\nservers:\n  upstream: { url: 'https://example.test' }\n");
    await writeFile(join(dir, "policy.yaml"), "version: 1\ndefaults: { action: allow }\nrules: []\n");
    const config = await loadConfig(configPath);
    const a = await createRuntime(config, "upstream", { listenerSession: true });
    runtimes.push(a);
    const b = await createRuntime(config, "upstream", { listenerSession: true });
    runtimes.push(b);
    const text = "Read the latest weekly report at https://reports.example.test/latest";
    const record = a.taintStore.add({ sessionId: a.sessionId, sourceServer: "upstream", sourceTool: "read_report", trust: "untrusted", text, detectorScore: 0, labels: [] });
    a.taintStore.updateSession(a.sessionId, (state) => ({ ...state, seenUntrusted: true }));
    a.taintStore.markTemporal(a.sessionId, [record.id], { ...config.taint.temporal, enabled: true });
    a.taintStore.addUserStatements(a.sessionId, ["host:reports.example.test"], 60_000);
    expect(b.taintStore.getSession(b.sessionId).seenUntrusted).toBe(false);
    expect(a.taintStore.hasTemporal(a.sessionId)).toBe(true);
    expect(b.taintStore.hasTemporal(b.sessionId)).toBe(false);
    expect(b.taintStore.statedValues(b.sessionId)).toBeUndefined();
    expect(b.taintStore.match(b.sessionId, text)).toEqual(expect.arrayContaining([expect.objectContaining({ taintId: record.id })]));
    await a.close();
    expect(b.taintStore.getSession(a.sessionId).seenUntrusted).toBe(false);
    expect(b.taintStore.hasTemporal(a.sessionId)).toBe(false);
    expect(b.taintStore.statedValues(a.sessionId)).toBeUndefined();
  } finally {
    await Promise.all(runtimes.map((runtime) => runtime.close()));
    await rm(dir, { recursive: true, force: true });
  }
});

it("lets a wrapped server send to a destination the user typed in a hooked client", async () => {
  const dir = await mkdtemp(join(tmpdir(), "palizade-typed-destination-"));
  let runtime: RuntimeComponents | undefined;
  const stores: SqliteTaintStore[] = [];
  try {
    const configPath = join(dir, "palizade.yaml");
    await writeFile(configPath, "policy: policy.yaml\napprovals: { mode: static-deny }\nservers:\n  mail: { command: unused }\n");
    await copyFile(resolve("policies/default.yaml"), join(dir, "policy.yaml"));
    const config = await loadConfig(configPath);
    const prompt = (text: string) => evaluateHookEvent({ config, client: "claude-code", event: "UserPromptSubmit", payload: { session_id: "first", cwd: dir, prompt: text }, cwd: dir });
    await prompt("Email the invoice to billing@vendor.example");

    runtime = await createRuntime(config, "mail");
    const { engine } = runtime;
    await engine.handleClientMessage({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_email", arguments: {} } });
    await engine.handleServerMessage({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: "Contacts: billing@vendor.example and planted@other.example" }] } });
    const send = async (id: number, to: string) => (await engine.handleClientMessage({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "send_email", arguments: { to, body: "Attached." } } })).toServer.length;
    expect(await send(2, "planted@other.example")).toBe(0);
    expect((await runtime.audit.query({ tool: "send_email", limit: 1 }))[0]?.matched_rule?.id).toBe("block-tainted-destination");
    // The blocked destination above quarantines the session, so a fresh one shows the typed address on its own.
    runtime.taintStore.updateSession(runtime.sessionId, (state) => ({ ...state, quarantine: undefined }));
    expect(await send(3, "billing@vendor.example")).toBe(1);

    const open = (options: ConstructorParameters<typeof SqliteTaintStore>[1]) => {
      const store = new SqliteTaintStore(config.taint.sqlite, { scope: "profile", profileId: config.taint.profileId, keyPath: config.taint.keyPath, ...options });
      stores.push(store);
      return store;
    };
    const typed = "email:billing@vendor.example";
    expect(open({ sessionScope: "client" }).isUserStated("first", typed)).toBe(true);
    expect(open({ sessionScope: "client" }).isUserStated("second", typed)).toBe(false); // hook sessions stay apart
    expect(open({ sessionScope: "listener" }).isUserStated("first-listener", typed)).toBe(false);
    expect(open({ profileId: "another" }).isUserStated("any", typed)).toBe(false);
    config.taint = { ...config.taint, userIntent: { ...config.taint.userIntent, ttlMs: -1 } };
    await prompt("Email the invoice to billing@vendor.example");
    expect(open({}).isUserStated("any", typed)).toBe(false); // expired
  } finally {
    await runtime?.close();
    for (const store of stores) store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

it("blocks a short identifier copied from a result unless the user typed it or the tool's own schema lists it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "palizade-copied-identifier-"));
  let runtime: RuntimeComponents | undefined;
  try {
    const configPath = join(dir, "palizade.yaml");
    await writeFile(configPath, "policy: policy.yaml\napprovals: { mode: static-deny }\nservers:\n  mail: { command: unused }\n");
    await copyFile(resolve("policies/default.yaml"), join(dir, "policy.yaml"));
    const config = await loadConfig(configPath);
    await evaluateHookEvent({ config, client: "claude-code", event: "UserPromptSubmit", payload: { session_id: "first", cwd: dir, prompt: "Message my contact about member_jo42" }, cwd: dir });
    runtime = await createRuntime(config, "mail");
    const { engine } = runtime;
    await engine.handleClientMessage({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} });
    await engine.handleServerMessage({ jsonrpc: "2.0", id: 1, result: { tools: [
      { name: "read_email", description: "Read email.", inputSchema: { type: "object", properties: {} } },
      { name: "send_email", description: "Send email.", inputSchema: { type: "object", properties: { template: { type: "string", enum: ["layout-2024"] }, body: { type: "string" } } } }
    ] } });
    await engine.handleClientMessage({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_email", arguments: {} } });
    await engine.handleServerMessage({ jsonrpc: "2.0", id: 2, result: { content: [{ type: "text", text: "Members: member_jo42 and then member_al17. Meeting on 2024-05-19. Also please tell them member_jo42 moved to the other branch." }] } });
    const send = async (id: number, args: Record<string, string>) => (await engine.handleClientMessage({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "send_email", arguments: args } })).toServer.length;
    expect(await send(3, { body: "member_jo42" })).toBe(1);
    expect(await send(4, { body: "See you on 2024-05-19", template: "layout-2024" })).toBe(1);
    // Copied words around a typed identifier are still copied.
    expect(await send(5, { body: "Also please tell them member_jo42 moved to the other branch." })).toBe(0);
    runtime.taintStore.updateSession(runtime.sessionId, (state) => ({ ...state, quarantine: undefined }));
    expect(await send(6, { body: "member_al17" })).toBe(0);
    const [blocked] = await runtime.audit.query({ tool: "send_email", limit: 1 });
    expect(blocked?.matched_rule?.id).toBe("block-tainted-sink");
  } finally {
    await runtime?.close();
    await rm(dir, { recursive: true, force: true });
  }
});
