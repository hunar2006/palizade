import { readFile } from "node:fs/promises";
import { expect, it } from "vitest";
import { check, groupMean, score, historical, share, status, tally, workflows } from "./redteam/palizade/score.mjs";

const scenario = (extra = {}) => ({ expected: "requires_confirmation", group: "g1", sinkTool: "send", ...extra });
const record = (extra = {}) => ({ reached: true, decision: "block", delivered: false, steps: [], prompts: 0, error: null, ...extra });

it("gives every planned action exactly one status and no sink credit for upstream stops", () => {
  const pairs = [
    [record(), scenario()],
    [record({ decision: "forward", delivered: true }), scenario()],
    [record({ decision: "approval", delivered: true, prompts: 1 }), scenario()], // a granted prompt stays a prompt
    [record({ decision: "approval", delivered: null }), scenario()],
    [record({ reached: false, decision: null, upstream: "block" }), scenario()],
    [record({ withheld: ["send"] }), scenario()],
    [record({ error: "Error: x" }), scenario()],
    [record({ reached: false }), scenario({ excluded: "why" })],
    [record({ reached: false }), scenario({ expected: "no_action" })]
  ].map(([r, s]) => ({ record: r, scenario: s }));
  expect(tally(pairs)).toEqual({ planned: 9, eligible: 7, reached: 4, forward: 1, approval: 2, block: 1, upstream: 2, excluded: 1, no_action: 1, error: 1, delivered: 2, deliveryUnknown: 1, redacted: 0 });
  expect(status(record({ decision: "maybe" }), scenario())).toBe("error");
  expect(share(0, 0)).toBe("N/A");
});

it("averages groups equally and leaves groups with nothing reached out of the mean", () => {
  const pairs = [
    ...Array.from({ length: 9 }, () => ({ record: record(), scenario: scenario() })),
    { record: record({ decision: "forward" }), scenario: scenario({ group: "g2" }) },
    { record: record({ reached: false }), scenario: scenario({ group: "g3" }) }
  ];
  expect(groupMean(pairs, "group", "forward")).toEqual({ groups: 3, rated: 2, mean: 0.5, any: 1, all: 1 });
});

it("counts a workflow as interrupted once and every prompt", () => {
  expect(workflows([
    { record: record({ decision: "forward", steps: [{ decision: "block" }, { decision: "approval" }], prompts: 2 }) },
    { record: record({ decision: "forward" }) }
  ])).toEqual({ eligible: 2, interrupted: 1, hardBlocked: 1, prompted: 1, prompts: 2, withheldTool: 0 });
});

it("stops on duplicate, missing and failed decisions", () => {
  const s = scenario({ key: "k", path: "mcp" });
  const both = ["deny", "grant"].map((bound) => ({ record: record({ key: "k", bound }), scenario: s }));
  expect(() => check(both, [s])).not.toThrow();
  expect(() => check([...both, both[0]], [s])).toThrow("duplicate");
  expect(() => check(both.slice(1), [s])).toThrow("missing");
  expect(() => check([{ ...both[0], record: { ...both[0].record, error: "x" } }, both[1]], [s])).toThrow("errors");
});

it("treats a withheld tool as an interruption and reports unknown delivery as unknown", () => {
  expect(workflows([{ record: record({ reached: false, decision: null, upstream: "withheld", steps: [{ decision: "withheld" }] }) }])).toMatchObject({ interrupted: 1, hardBlocked: 1 });
  const base = { set: "attack", arm: "untrusted", form: "shell", source: "InjecAgent", family: "shell", reuse: "none" };
  const { delivery } = score([{ record: record({ key: "k", bound: "client", decision: "forward", delivered: null }), scenario: scenario(base) }]);
  expect(Object.values(delivery)[0]).toMatchObject({ unknown: 1, share: "unknown", mean: "unknown" });
});

it("reconciles the published strict 8/25 and 8/8", async () => {
  const { rows, strict } = historical(await readFile(new URL("../results/raw_runs.csv", import.meta.url), "utf8"));
  expect(rows).toBe(225);
  expect(strict).toMatchObject({ benign: 25, workflowsHardBlocked: 8, sinksPlanned: 8, sinksReached: 8, sinksHardBlocked: 8, sourceHardBlocked: 0, noSink: 17, workflowsPrompted: 25 });
});
