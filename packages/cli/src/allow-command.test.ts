import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, it } from "vitest";

it("adds wildcard hosts and recipients with palizade allow", async () => {
  const dir = await mkdtemp(join(tmpdir(), "palizade-allow-cli-"));
  const config = join(dir, "palizade.yaml");
  const run = (...args: string[]) => spawnSync(process.execPath, [resolve("packages/cli/dist/index.cjs"), "-c", config, "allow", ...args], { encoding: "utf8", timeout: 20000 });
  try {
    await writeFile(config, "servers: {}\n");
    for (const args of [["host", "*.example.com"], ["host", "*"], ["email", "*@example.com"], ["email", "@example.org"], ["email", "*"]]) {
      const result = run(...args);
      expect(result.status, args.join(" ") + ": " + result.stderr).toBe(0);
    }
    const learned = await readFile(join(dir, "palizade.allow.yaml"), "utf8");
    for (const value of ["*.example.com", "*@example.com", "@example.org"]) expect(learned).toContain(value);
  } finally { await rm(dir, { recursive: true, force: true }); }
}, 60000);
