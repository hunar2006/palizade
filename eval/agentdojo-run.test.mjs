import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { expect, it, vi } from "vitest";

vi.mock("node:child_process", () => ({ spawnSync: vi.fn(() => ({ status: 0 })) }));
vi.mock("node:fs", () => ({
  appendFileSync: vi.fn(),
  existsSync: () => true,
  mkdirSync: vi.fn(),
  readFileSync: vi.fn(() => '{"rows":[]}')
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

it("keeps the sealed travel suite out of the scheduled workflow and its comparison", async () => {
  const fs = await vi.importActual("node:fs");
  const workflow = fs.readFileSync(".github/workflows/agentdojo.yml", "utf8");
  const command = /run: pnpm eval:agentdojo (.+)/u.exec(workflow)[1].trim().split(" ");
  expect(command[command.indexOf("--suites") + 1].split(",").sort()).toEqual(["banking", "slack", "workspace"]);

  // Banking got worse. The reference's travel row must not hide it.
  const row = (suite, attack_success) => ({ suite, approvals: "deny", runs: "attacked", attack_success });
  readFileSync.mockImplementation((file) => JSON.stringify({ rows: file.includes("user-intent") ? [row("banking", 0), row("travel", 5)] : [row("banking", 1)] }));
  spawnSync.mockClear();
  vi.resetModules();
  const { argv, exitCode } = process;
  process.argv = [argv[0], "run.mjs", "--refresh", ...command];
  try {
    await import("./agentdojo/run.mjs");
    expect(process.exitCode).toBe(1);
  } finally {
    process.argv = argv;
    process.exitCode = exitCode;
  }
  const calls = spawnSync.mock.calls.map(([, args]) => args);
  expect(calls[0].slice(-2)).toEqual(["--suites", "workspace,banking,slack"]);
  expect(calls.flat().join(" ")).not.toContain("travel");
});
