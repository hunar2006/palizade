import readline from "node:readline/promises";
import { describe, expect, it, vi } from "vitest";
import { StaticApprovalProvider, TerminalApprovalProvider, createApprovalRequest } from "./terminal.js";

describe("StaticApprovalProvider", () => {
  it("returns deterministic decisions for tests", async () => {
    const provider = new StaticApprovalProvider(false, "blocked in test");
    const decision = await provider.requestApproval(createApprovalRequest({
      sessionId: "s1",
      reason: "tainted sink",
      taintIds: ["t1"],
      summary: "send_email wants tainted URL",
      timeoutMs: 100
    }));

    expect(decision.approved).toBe(false);
    expect(decision.reason).toBe("blocked in test");
  });

  it("denies requests that require a human even with static allow", async () => {
    const decision = await new StaticApprovalProvider(true).requestApproval(createApprovalRequest({
      sessionId: "s1", reason: "Tainted destination", requireHuman: true, taintIds: [], summary: "Review this call", timeoutMs: 100
    }));
    expect(decision.approved).toBe(false);
  });
});

it("preserves reason lines and escaped payload in the terminal prompt", async () => {
  const descriptors = [process.stdin, process.stdout].map((stream) => Object.getOwnPropertyDescriptor(stream, "isTTY"));
  const question = vi.fn(async () => "yes");
  const createInterface = vi.spyOn(readline, "createInterface").mockReturnValue({ question, close: vi.fn() } as unknown as readline.Interface);
  for (const stream of [process.stdin, process.stdout]) Object.defineProperty(stream, "isTTY", { value: true, configurable: true });
  try {
    const reason = 'Tool: "send_email"\n--- Call arguments ---\n"$.body" = "one\\ntwo\\u{1B}"';
    expect((await new TerminalApprovalProvider().requestApproval(createApprovalRequest({
      sessionId: "s1", reason, taintIds: [], summary: "Review this call", timeoutMs: 100
    }))).approved).toBe(true);
    expect(question).toHaveBeenCalledWith(expect.stringContaining(`Reason: ${reason}\nSummary:`));
  } finally {
    createInterface.mockRestore();
    [process.stdin, process.stdout].forEach((stream, index) => {
      const descriptor = descriptors[index];
      if (descriptor) Object.defineProperty(stream, "isTTY", descriptor);
      else Reflect.deleteProperty(stream, "isTTY");
    });
  }
});
