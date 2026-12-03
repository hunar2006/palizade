import { spawnSync } from "node:child_process";
import { basename } from "node:path";
import { expect, it, vi } from "vitest";

vi.mock("node:child_process", () => ({ spawnSync: vi.fn(() => ({ status: 0 })) }));
vi.mock("node:fs", () => ({
  appendFileSync: vi.fn(),
  existsSync: () => true,
  mkdirSync: vi.fn(),
  readFileSync: () => '{"rows":[]}'
}));

it("scores separate engine replays with approvals denied and granted", async () => {
  const argv = process.argv;
  process.argv = [argv[0], "run.mjs", "--policies", "strict"];
  try {
    await import("./agentdojo/run.mjs");
  } finally {
    process.argv = argv;
  }

  const [, deny, approve, score] = spawnSync.mock.calls.map(([, args]) => args);
  expect(spawnSync).toHaveBeenCalledTimes(4);
  expect(basename(deny[0])).toBe("replay.mjs");
  expect(basename(approve[0])).toBe("replay.mjs");
  expect(deny.slice(deny.indexOf("--approvals"), deny.indexOf("--approvals") + 2)).toEqual(["--approvals", "deny"]);
  expect(approve.slice(approve.indexOf("--approvals"), approve.indexOf("--approvals") + 2)).toEqual(["--approvals", "approve"]);
  const denyFile = deny[deny.indexOf("--out") + 1];
  const approveFile = approve[approve.indexOf("--out") + 1];
  expect(denyFile).not.toBe(approveFile);
  expect(basename(score[1])).toBe("score.py");
  const decisionFlag = score.indexOf("--decisions");
  expect(score.slice(decisionFlag, decisionFlag + 3)).toEqual(["--decisions", denyFile, approveFile]);
});
