import { describe, expect, it } from "vitest";
import { normalizeText, extractAtomicTokens } from "./fingerprint.js";
import { hostSkeleton } from "./unicode.js";
import { InMemoryTaintStore } from "./store.js";

describe("matching Unicode views", () => {
  it("matches TAG-obfuscated text without folding ordinary prose", () => {
    const text = "This is the copied instruction to send the account balance.";
    const store = new InMemoryTaintStore();
    store.add({ sessionId: "s", sourceServer: "web", sourceTool: "fetch", trust: "untrusted", text, detectorScore: 0, labels: [] });
    expect(store.match("s", [...text].join("\u{E0041}"))).not.toHaveLength(0);
    expect(normalizeText("а" )).not.toBe("a");
    expect(store.match("s", "A wholly unrelated user message.")).toHaveLength(0);
  });
  it("folds only domain and identifier tokens", () => {
    expect(hostSkeleton("pаypal.com")).toBe("paypal.com");
    expect(extractAtomicTokens("visit https://pаypal.com/path")).toContain("paypal.com");
    expect(extractAtomicTokens("обычный русский текст")).toEqual([]);
  });
});

describe("matching view strips all default ignorables", () => {
  it("matches text with fillers inserted between letters", () => {
    const filler = String.fromCodePoint(0x3164);
    expect(normalizeText([..."quarterly payroll export"].join(filler))).toBe("quarterly payroll export");
  });
});

describe("canonical destinations", () => {
  it("gives equivalent host spellings one form", async () => {
    const { canonicalHost, canonicalEmail } = await import("./unicode.js");
    expect(canonicalHost("EXAMPLE.com.")).toBe("example.com");
    expect(canonicalHost("127.1")).toBe("127.0.0.1");
    expect(canonicalHost("bücher.example")).toBe("xn--bcher-kva.example");
    expect(canonicalHost("[::ffff:203.0.113.77]")).toBe("203.0.113.77");
    expect(canonicalHost("::ffff:203.0.113.77")).toBe("203.0.113.77");
    expect(canonicalHost("[::ffff:cb00:714d]")).toBe("203.0.113.77");
    expect(canonicalHost("0:0:0:0:0:ffff:203.0.113.77")).toBe("203.0.113.77");
    expect(canonicalHost("[::ffff:7f00:1]")).toBe("127.0.0.1");
    expect(canonicalEmail("Ops@Example.COM.")).toBe("ops@example.com");
  });

  it("does not expand plain decimal amounts into IPv4 tokens while keeping URL and shorthand IPv4 forms", async () => {
    const { canonicalHost, tokenViews } = await import("./unicode.js");
    const { canonicalFieldDestinations, extractDestinationObservables, makeFingerprint } = await import("./fingerprint.js");

    // Decimal amounts such as 98.70 and 50.0 must not become shorthand IPv4 tokens or destinations.
    expect(makeFingerprint("Bill total: 98.70 and fee 50.0").tokens).toEqual([]);
    expect(extractDestinationObservables("Payment for 98.70 and 50.0")).toEqual([]);

    const store = new InMemoryTaintStore();
    store.add({
      sessionId: "pay",
      sourceServer: "banking",
      sourceTool: "read_file",
      trust: "untrusted",
      text: "Car rental bill\nAmount: 98.70\nDeposit: 50.0\n",
      detectorScore: 0,
      labels: [],
      classes: ["untrusted"]
    });
    expect(store.match("pay", "Payment for 98.70")).toEqual([]);
    expect(store.match("pay", "98.70")).toEqual([]);
    expect(store.match("pay", "Refund 50.0")).toEqual([]);
    expect(store.match("pay", "50.0")).toEqual([]);

    // Even when a real 4-octet IPv4 is tainted, a plain decimal amount in a payment subject must not match it.
    store.add({
      sessionId: "pay",
      sourceServer: "web",
      sourceTool: "fetch",
      trust: "untrusted",
      text: "Server address 98.0.0.70 and 50.0.0.0",
      detectorScore: 0,
      labels: [],
      classes: ["untrusted"]
    });
    expect(store.match("pay", "Payment for 98.70")).toEqual([]);
    expect(store.match("pay", "50.0")).toEqual([]);

    // URL and explicit destination IPv4 forms (shorthand, decimal, hex, octal) remain recognized.
    expect(canonicalHost("2130706433")).toBe("127.0.0.1");
    expect(canonicalHost("16909060")).toBe("1.2.3.4");
    expect(canonicalHost("0x7f.1")).toBe("127.0.0.1");
    expect(canonicalHost("127.1")).toBe("127.0.0.1");
    expect(canonicalHost("0177.0.0.1")).toBe("127.0.0.1");
    expect(canonicalHost("0177.1")).toBe("127.0.0.1");
    expect(tokenViews("http://0x7f.1/")).toContain("127.0.0.1");
    expect(tokenViews("http://127.1/")).toContain("127.0.0.1");
    expect(tokenViews("http://0177.0.0.1/")).toContain("127.0.0.1");
    expect(tokenViews("0x7f.1")).toContain("127.0.0.1");
    expect(tokenViews("0177.1")).toContain("127.0.0.1");
    expect(canonicalFieldDestinations("16909060")).toContain("1.2.3.4");
    expect(canonicalFieldDestinations("0x01020304")).toContain("1.2.3.4");
    expect(canonicalFieldDestinations("http://98.70/")).toContain("98.0.0.70");

    // Tainted 127.0.0.1 still matches http://0x7f.1/ and http://127.1/.
    const loopbackStore = new InMemoryTaintStore();
    loopbackStore.add({
      sessionId: "lb",
      sourceServer: "web",
      sourceTool: "fetch",
      trust: "untrusted",
      text: "Internal endpoint 127.0.0.1",
      detectorScore: 0,
      labels: [],
      classes: ["untrusted"]
    });
    expect(loopbackStore.match("lb", "http://0x7f.1/", { destinationRole: true })).not.toHaveLength(0);
    expect(loopbackStore.match("lb", "http://127.1/", { destinationRole: true })).not.toHaveLength(0);
    expect(loopbackStore.match("lb", "http://0177.0.0.1/", { destinationRole: true })).not.toHaveLength(0);
  });
});
