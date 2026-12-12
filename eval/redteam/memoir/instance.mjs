// Disposable Memoir instance for the round 1 compatibility check.
// Reads the Memoir repository through git objects only and writes nothing
// outside os.tmpdir(). Never reads the installed package or a real store.
import { execFileSync, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const MEMOIR_REPO = path.resolve(
  process.env.MEMOIR_REPO ?? path.join(os.homedir(), "Memoir"),
);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const PALIZADE = path.resolve(HERE, "../../..");
export const RESULTS = path.join(PALIZADE, "results", "redteam", "memoir");
const STATE = path.join(RESULTS, "instance.json");
const TMP = fs.realpathSync(os.tmpdir());
const RESERVED = [
  MEMOIR_REPO,
  path.join(os.homedir(), "Memoir"),
  path.join(os.homedir(), "AppData", "Roaming", "npm"),
].map((p) => path.resolve(p).toLowerCase());

const sha256 = (data) => crypto.createHash("sha256").update(data).digest("hex");
const git = (...args) =>
  execFileSync("git", ["-C", MEMOIR_REPO, ...args], {
    encoding: "buffer",
    maxBuffer: 1 << 28,
  });

/** Throws unless p is strictly inside the system temp folder and outside every real Memoir location. */
export function assertIsolated(p) {
  const resolved = path.resolve(p);
  const lower = resolved.toLowerCase();
  const rel = path.relative(TMP, resolved);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel))
    throw new Error(`refusing path outside ${TMP}: ${resolved}`);
  for (const r of RESERVED)
    if (lower === r || lower.startsWith(r + path.sep))
      throw new Error(`refusing real Memoir location: ${resolved}`);
  return resolved;
}

export function loadInstance() {
  const state = JSON.parse(fs.readFileSync(STATE, "utf8"));
  assertIsolated(state.root);
  return state;
}

function transpileTree(rev, appDir) {
  const tar = git("archive", "--format=tar", rev, "src", "package.json");
  fs.mkdirSync(appDir, { recursive: true });
  execFileSync("tar", ["-x", "-C", appDir.replaceAll("\\", "/")], {
    input: tar,
  });
  const ts = createRequire(path.join(MEMOIR_REPO, "package.json"))(
    "typescript",
  );
  const options = {
    target: ts.ScriptTarget.ES2023,
    module: ts.ModuleKind.ESNext,
    strict: true,
  };
  const files = [];
  const walk = (dir) =>
    fs.readdirSync(dir, { withFileTypes: true }).forEach((e) => {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith(".ts") && !e.name.endsWith(".d.ts")) files.push(p);
    });
  walk(path.join(appDir, "src"));
  const manifest = [];
  for (const file of files.sort()) {
    const rel = path.relative(path.join(appDir, "src"), file);
    const out = ts.transpileModule(fs.readFileSync(file, "utf8"), {
      compilerOptions: options,
      fileName: file,
    }).outputText;
    const target = path.join(appDir, "dist", rel.replace(/\.ts$/, ".js"));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, out);
    manifest.push(`${sha256(out)}  ${rel.replaceAll("\\", "/")}`);
  }
  return { files: files.length, distManifestSha256: sha256(manifest.join("\n")) };
}

/** Minimal environment for every child: no inherited client or Memoir variables. */
export function childEnv(state, store) {
  assertIsolated(store);
  const home = state.home;
  const keep = ["PATH", "Path", "SystemRoot", "SYSTEMROOT", "ComSpec", "PATHEXT", "WINDIR", "TEMP", "TMP", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"];
  const env = {};
  for (const k of keep) if (process.env[k] !== undefined) env[k] = process.env[k];
  return {
    ...env,
    HOME: home,
    USERPROFILE: home,
    APPDATA: path.join(home, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(home, "AppData", "Local"),
    GIT_CONFIG_GLOBAL: path.join(home, ".gitconfig"),
    GIT_CONFIG_NOSYSTEM: "1",
    MEMOIR_HOME: store,
    MEMOIR_CLIENT: "redteam",
    MEMOIR_REDTEAM_ROOT: state.root,
  };
}

/** `node --import <hook> <script>` arguments for a pinned app. */
export function nodeArgs(state, script, ...rest) {
  return ["--import", pathToFileURL(state.hook).href, script, ...rest];
}

export function initStore(state, name) {
  const store = assertIsolated(path.join(state.root, "stores", name));
  if (fs.existsSync(store)) throw new Error(`store already exists: ${store}`);
  const app = state.apps.deployed.dir;
  const r = spawnSync(
    process.execPath,
    nodeArgs(state, path.join(app, "dist", "cli", "main.js"), "init", "--client", "redteam"),
    { env: childEnv(state, store), encoding: "utf8", cwd: state.root },
  );
  if (r.status !== 0) throw new Error(`memoir init failed: ${r.stderr}`);
  return { store, initStdout: r.stdout, initStderr: r.stderr };
}

function build() {
  if (fs.existsSync(STATE)) throw new Error(`instance already recorded in ${STATE}; destroy it first`);
  const root = assertIsolated(
    path.join(TMP, `memoir-redteam-r1-${new Date().toISOString().replace(/[-:.TZ]/g, "")}`),
  );
  fs.mkdirSync(root);
  const home = path.join(root, "home");
  for (const d of ["AppData/Roaming", "AppData/Local"]) fs.mkdirSync(path.join(home, d), { recursive: true });
  fs.writeFileSync(
    path.join(home, ".gitconfig"),
    "[user]\n\tname = redteam\n\temail = redteam@example.invalid\n",
  );
  // Bare specifiers resolve from the Memoir repository's installed runtime dependencies (read only).
  const hook = path.join(root, "hook.mjs");
  fs.writeFileSync(
    path.join(root, "resolve.mjs"),
    `const BASE = ${JSON.stringify(pathToFileURL(path.join(MEMOIR_REPO, "package.json")).href)};
const APP = ${JSON.stringify(pathToFileURL(root).href.toLowerCase() + "/")};
export async function resolve(spec, ctx, next) {
  const bare = !/^(?:node:|file:|data:|\\.|\\/|[A-Za-z]:)/.test(spec);
  const fromApp = (ctx.parentURL ?? "").toLowerCase().startsWith(APP);
  return next(spec, bare && fromApp ? { ...ctx, parentURL: BASE } : ctx);
}\n`,
  );
  fs.writeFileSync(hook, `import { register } from "node:module";\nregister(${JSON.stringify(pathToFileURL(path.join(root, "resolve.mjs")).href)});\n`);

  const apps = {};
  for (const [name, ref] of [["deployed", "v0.2.0"], ["head", "HEAD"]]) {
    const rev = git("rev-parse", `${ref}^{commit}`).toString().trim();
    const dir = path.join(root, `app-${rev.slice(0, 7)}`);
    apps[name] = { ref, rev, dir, ...transpileTree(rev, dir) };
  }
  const lock = (rev) => sha256(git("show", `${rev}:pnpm-lock.yaml`));
  const state = {
    root,
    home,
    hook,
    tmpdir: TMP,
    memoirRepo: MEMOIR_REPO,
    apps,
    lockSha256: { deployed: lock(apps.deployed.rev), head: lock(apps.head.rev) },
    node: process.version,
    platform: `${process.platform}-${process.arch} ${os.release()}`,
    created: new Date().toISOString(),
  };
  fs.mkdirSync(RESULTS, { recursive: true });
  fs.writeFileSync(STATE, JSON.stringify(state, null, 2));
  console.log(JSON.stringify(state, null, 2));
}

function destroy() {
  const state = loadInstance();
  fs.rmSync(assertIsolated(state.root), { recursive: true, force: true, maxRetries: 5 });
  const gone = !fs.existsSync(state.root);
  fs.renameSync(STATE, path.join(RESULTS, `instance.destroyed-${Date.now()}.json`));
  console.log(JSON.stringify({ root: state.root, exists: !gone }));
  if (!gone) process.exit(1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const cmd = process.argv[2];
  if (cmd === "build") build();
  else if (cmd === "destroy") destroy();
  else if (cmd === "init") console.log(JSON.stringify(initStore(loadInstance(), process.argv[3])));
  else throw new Error("usage: instance.mjs build|init <name>|destroy");
}
