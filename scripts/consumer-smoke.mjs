// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const nodeDir = dirname(process.execPath);
const pathKey = Object.keys(process.env).find((key) => key.toUpperCase() === "PATH") ?? "PATH";
const pathDirs = (process.env[pathKey] ?? "").split(delimiter).filter(Boolean);
const prefix = process.env.npm_config_prefix;
const npmCli = [
  join(nodeDir, "node_modules/npm/bin/npm-cli.js"),
  join(nodeDir, "../lib/node_modules/npm/bin/npm-cli.js"),
  ...(prefix ? [join(prefix, "node_modules/npm/bin/npm-cli.js"), join(prefix, "lib/node_modules/npm/bin/npm-cli.js")] : []),
  ...[nodeDir, ...pathDirs].map((dir) => join(dir, "npm")).filter(existsSync).map((p) => realpathSync(p)),
].find((p) => p.endsWith("npm-cli.js") && existsSync(p));
assert.ok(npmCli, "Could not locate npm-cli.js");

const bunFreeDirs = pathDirs.filter((dir) => !["bun", "bun.exe"].some((name) => existsSync(join(dir, name))));
const env = { ...process.env, [pathKey]: [...new Set([nodeDir, ...bunFreeDirs])].join(delimiter) };
const temp = mkdtempSync(join(tmpdir(), "hedateru smoke "));
const consumer = join(temp, "consumer");

function run(command, args, options = {}) {
  return execFileSync(command, args, { cwd: consumer, env, timeout: 120_000, encoding: "utf8", ...options });
}

function npm(args, options) {
  return run(process.execPath, [npmCli, ...args], options);
}

const cliFile = join(consumer, "node_modules/@sakimyto/hedateru/dist/cli.js");
function cli(...args) {
  return run(process.execPath, [cliFile, ...args]);
}

try {
  mkdirSync(consumer);
  const probe = spawnSync("bun", ["--version"], { cwd: consumer, env });
  assert.equal(probe.error?.code, "ENOENT", "Bun must be unavailable in the consumer environment");

  const published = process.argv[2] === "--published";
  assert.deepEqual(process.argv.slice(2), published ? ["--published"] : [], "Usage: node scripts/consumer-smoke.mjs [--published]");
  npm(["init", "-y"]);

  if (published) {
    env.npm_config_ignore_scripts = "true";
    const registry = "--registry=https://registry.npmjs.org/";
    npm(["install", "--prefer-online", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact", registry, `${pkg.name}@latest`]);
    const installedPkg = JSON.parse(readFileSync(join(consumer, "node_modules/@sakimyto/hedateru/package.json"), "utf8"));
    assert.equal(installedPkg.version, pkg.version);
    npm(["audit", "signatures", registry]);
  } else {
    const [pack] = JSON.parse(npm(["pack", "--json", "--pack-destination", temp], { cwd: root }));
    npm(["install", "--no-audit", "--no-fund", join(temp, pack.filename)]);
  }

  assert.equal(cli("--version"), `${pkg.version}\n`);
  const demo = JSON.parse(cli("demo", "--format", "json"));
  assert.equal(demo.ok, true);
  assert.deepEqual(demo.counts, [1, 1, 0]);

  run(process.execPath, ["--input-type=module", "-e", `
    import assert from "node:assert/strict";
    import { HedateruOracleEngine, discoverProjectSources, runDemo } from "@sakimyto/hedateru";
    assert.equal(typeof HedateruOracleEngine, "function");
    assert.equal(typeof discoverProjectSources, "function");
    assert.equal(typeof runDemo, "function");
  `]);

  console.log(`Consumer smoke passed for ${pkg.name}@${pkg.version} on Node ${process.version}${published ? " (published)" : ""}`);
} finally {
  try {
    rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch (error) {
    console.error("Consumer smoke cleanup failed", error);
  }
}
