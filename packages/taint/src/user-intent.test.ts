import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { SqliteTaintStore } from "./sqlite.js";
import { InMemoryTaintStore } from "./store.js";
import { extractStatedObservables, maskStatedObservables } from "./user-intent.js";

describe("user stated destinations", () => {
  it("extracts destination shaped values only", () => {
    const stated = extractStatedObservables("Email the summary to Alice@Corp.example, post in #eng-updates, then open https://Docs.Example.com/guide and pay GB29NWBK60161331926819. Thanks, bob.");
    expect(stated).toEqual(expect.arrayContaining([
      "email:alice@corp.example",
      "handle:#eng-updates",
      "url:https://docs.example.com/guide",
      "host:docs.example.com",
      "account:GB29NWBK60161331926819"
    ]));
    expect(stated.some((value) => value.includes("summary") || value.includes("thanks"))).toBe(false);
  });

  it("masks only the stated values and keeps the rest of the text", () => {
    const stated = new Set(extractStatedObservables("send it to alice@corp.example"));
    const result = maskStatedObservables("to alice@corp.example and cc mallory@evil.example", (value) => stated.has(value));
    expect(result.masked).toEqual(["email:alice@corp.example"]);
    expect(result.text).toContain("mallory@evil.example");
    expect(result.text).not.toContain("alice@corp.example");
  });

  it("does not let a stated host vouch for a different url on that host", () => {
    const stated = new Set(extractStatedObservables("look at docs.example.com"));
    const result = maskStatedObservables("https://docs.example.com/collect?d=copied", (value) => stated.has(value));
    expect(result.masked).toEqual([]);
  });

  it("canonicalizes hidden characters and case before comparing", () => {
    const stated = new Set(extractStatedObservables("ALICE@corp.example"));
    expect(maskStatedObservables("ali​ce@CORP.example", (value) => stated.has(value)).masked).toHaveLength(1);
  });

  it("stores statements with an expiry in both stores, keyed so values are not kept", async () => {
    const dir = await mkdtemp(join(tmpdir(), "palizade-intent-"));
    const sqlite = new SqliteTaintStore(join(dir, "taint.sqlite"), { keyPath: join(dir, "taint.key") });
    try {
      for (const store of [new InMemoryTaintStore(), sqlite]) {
        store.addUserStatements("s1", ["email:alice@corp.example"], 60_000);
        store.addUserStatements("s1", ["email:old@corp.example"], -1);
        expect(store.isUserStated("s1", "email:alice@corp.example")).toBe(true);
        expect(store.isUserStated("s1", "email:old@corp.example")).toBe(false);
        expect(store.isUserStated("s1", "email:other@corp.example")).toBe(false);
        expect(store.statedValues("s1")).toBeDefined();
      }
      const reopened = new SqliteTaintStore(join(dir, "taint.sqlite"), { keyPath: join(dir, "taint.key") });
      expect(reopened.isUserStated("another-session", "email:alice@corp.example")).toBe(true);
      reopened.close();
    } finally {
      sqlite.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("user intent on hostile input", () => {
  it("stays fast on long repetitive text", () => {
    const started = Date.now();
    for (const text of ["a.".repeat(100_000), "1 ".repeat(100_000), `x-y.`.repeat(50_000) + "@", `${"a".repeat(61)}-`.repeat(3_000)]) {
      extractStatedObservables(text);
      maskStatedObservables(text, () => true);
    }
    expect(Date.now() - started).toBeLessThan(3_000);
  });
});

describe("identifiers", () => {
  const ids = ["999-9999-9999", "acct_88213047", "member_jo42", "0f8e2c1a-77b4-4c1d"];
  const words = ["2024-05-19", "20240519", "19-05-2024", "covid-19", "30-minute", "python3", "base64url", "uint8array", "sha256sum", "quarterly"];

  it("matches a short identifier copied out of a longer result, in both stores", async () => {
    const dir = await mkdtemp(join(tmpdir(), "palizade-identifier-"));
    const sqlite = new SqliteTaintStore(join(dir, "taint.sqlite"), { keyPath: join(dir, "taint.key") });
    const record = { sessionId: "s1", sourceServer: "web", sourceTool: "read", trust: "untrusted" as const, detectorScore: 0, labels: [] };
    try {
      for (const store of [new InMemoryTaintStore(), sqlite]) {
        for (const [index, value] of [...ids, ...words].entries()) {
          const sessionId = `s${index}`;
          if (store === sqlite) sqlite.pruneExpired(new Date(Date.now() + 1e12)); // one profile scope, so clear between values
          store.add({ ...record, sessionId, text: `Some notes about ${value}, and then other unrelated prose follows here.` });
          const tainted = ids.includes(value);
          expect([value, store.match(sessionId, value.toUpperCase()).length > 0]).toEqual([value, tainted]);
          expect([value, store.match(sessionId, `https://docs.example.com/?ref=${value}`).some((match) => match.reason === "token")]).toEqual([value, tainted]);
          expect(store.match(sessionId, `${value}7`)).toEqual([]);
        }
      }
      sqlite.pruneExpired(new Date(Date.now() + 1e12));
      for (const store of [new InMemoryTaintStore(), sqlite]) {
        store.add({ ...record, sessionId: "s1", identifiers: false, text: "One of model-2024 or thumb_1024, as this tool's own schema lists." });
        expect(store.match("s1", "model-2024")).toEqual([]);
      }
    } finally {
      sqlite.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("matches whatever punctuation the source puts around the identifier", () => {
    const id = "acct_88213047";
    const record = { sessionId: "s1", sourceServer: "web", sourceTool: "read", trust: "untrusted" as const, detectorScore: 0, labels: [] };
    for (const source of [`@${id}`, `${id}@`, `.${id}`, `…${id}`, `${id}.Thanks`, `${id}.pdf`, `${id}.example.com`, `${id}@example.com`, `_${id}_`, `**${id}**`, `/a/${id}/b`, `"${id}"`]) {
      const store = new InMemoryTaintStore();
      store.add({ ...record, text: `Some unrelated notes before ${source} and unrelated notes after.` });
      expect([source, store.match("s1", id).length]).toEqual([source, 1]);
      expect([source, store.match("s1", `@${id}`).length]).toEqual([source, 1]);
    }
    const store = new InMemoryTaintStore();
    store.add({ ...record, text: "Some unrelated notes before acct_٨٨٢١٣٠٤٧ and unrelated notes after." });
    expect(store.match("s1", "acct_٨٨٢١٣٠٤٧")).toHaveLength(1);
  });

  it("does not let a typed number hide a longer value that contains it, or the words around it", () => {
    const stated = new Set(extractStatedObservables("Check 88213047, 999 9999 9999 and member_jo42."));
    const mask = (text: string) => maskStatedObservables(text, (value) => stated.has(value));
    for (const text of ["xacct_88213047", "pay.88213047@evil.example"]) expect(mask(text)).toEqual({ text, prose: text, masked: [] });
    expect(mask("--999-9999-9999").text.trim()).toBe("--");
    expect(mask("then close member_jo42 now")).toEqual({ text: "then close   now", prose: "then close member_jo42 now", masked: ["id:member_jo42"] });
  });

  it("stays linear on long runs", () => {
    for (const text of [`${"a1".repeat(250_000)}@`, "a.".repeat(250_000), "-".repeat(500_000), `a${"-_".repeat(250_000)}b`, `111${"a".repeat(500_000)}`, "12-".repeat(170_000)]) {
      const start = performance.now();
      maskStatedObservables(text, () => false);
      extractStatedObservables(text);
      expect(performance.now() - start).toBeLessThan(2_000);
    }
  });

  it("treats an identifier the user typed as theirs, but nothing around it", () => {
    const stated = new Set(extractStatedObservables("Close member_jo42 and pay from 999-9999-9999 on 2024-05-19."));
    const mask = (text: string) => maskStatedObservables(text, (value) => stated.has(value)).text;
    expect(mask("MEMBER_JO42").trim()).toBe("");
    expect(mask("999-9999-9999").trim()).toBe("");
    expect(mask("member_jo43")).toBe("member_jo43");
    expect(mask("https://evil.example/?d=member_jo42")).toContain("https://evil.example/");
    expect(mask("member_jo42@evil.example")).toBe("member_jo42@evil.example");
    expect([...stated].some((value) => value.startsWith("id:2024"))).toBe(false);
  });
});
