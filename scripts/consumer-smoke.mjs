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

  const args = process.argv.slice(2);
  const published = args[0] === "--published";
  const distTag = args[1] ?? "latest";
  const validChannels = new Set(["latest", "oidc-smoke", "beta"]);
  assert.ok(
    args.length === 0 || (published && args.length <= 2 && validChannels.has(distTag)),
    "Usage: node scripts/consumer-smoke.mjs [--published [latest|oidc-smoke|beta]]",
  );
  npm(["init", "-y"]);

  let expectedVersion = pkg.version;
  if (published) {
    const npmVersion = npm(["--version"]).trim();
    const auditHelp = npm(["audit", "signatures", "--help"]);
    assert.ok(
      auditHelp.includes("--include-attestations"),
      `--published requires an npm CLI supporting \`npm audit signatures --json --include-attestations\` (verified on npm 11.12.1+; found npm ${npmVersion}). Upgrade npm and re-run.`,
    );
    env.npm_config_ignore_scripts = "true";
    const { checkPublishedEvidence } = await import("./published-evidence.mjs");
    const registry = "--registry=https://registry.npmjs.org/";
    npm(["install", "--prefer-online", "--ignore-scripts", "--no-audit", "--no-fund", "--save-exact", registry, `${pkg.name}@${distTag}`]);
    const installedPkg = JSON.parse(readFileSync(join(consumer, "node_modules/@sakimyto/hedateru/package.json"), "utf8"));
    const lock = JSON.parse(readFileSync(join(consumer, "package-lock.json"), "utf8"));
    if (distTag === "latest") {
      assert.equal(installedPkg.version, pkg.version);
    } else {
      const stableMatch = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.exec(pkg.version);
      assert.ok(stableMatch, "package.json must have a stable version");
      const nextPatch = `${stableMatch[1]}.${stableMatch[2]}.${BigInt(stableMatch[3]) + 1n}`;
      const kind = distTag === "oidc-smoke" ? "oidc" : "beta";
      assert.match(installedPkg.version, new RegExp(`^${nextPatch.replaceAll(".", "\\.")}-${kind}\\.(0|[1-9][0-9]*)$`));
    }
    expectedVersion = installedPkg.version;
    const commit = run("git", ["rev-parse", "--verify", `refs/tags/v${expectedVersion}^{commit}`], { cwd: root }).trim();
    const audit = JSON.parse(npm(["audit", "signatures", "--json", "--include-attestations", registry]));
    checkPublishedEvidence({ audit, installed: lock.packages["node_modules/@sakimyto/hedateru"], version: expectedVersion, commit });
    console.log(`Verified npm ${distTag}, registry signatures and SLSA provenance for v${expectedVersion} at ${commit}`);
  } else {
    const [pack] = JSON.parse(npm(["pack", "--json", "--pack-destination", temp], { cwd: root }));
    npm(["install", "--no-audit", "--no-fund", join(temp, pack.filename)]);
  }

  assert.equal(npm(["exec", "--offline", "--", "hedateru", "--version"]).trim(), expectedVersion);
  assert.equal(cli("--version"), `${expectedVersion}\n`);
  const demo = JSON.parse(cli("demo", "--format", "json"));
  assert.equal(demo.ok, true);
  assert.deepEqual(demo.counts, [1, 1, 0]);

  run(process.execPath, ["--input-type=module", "-e", `
    import assert from "node:assert/strict";
    import { HedateruOracleEngine, TOOL_VERSION, discoverProjectSources, runDemo } from "@sakimyto/hedateru";
    assert.equal(typeof HedateruOracleEngine, "function");
    assert.equal(typeof discoverProjectSources, "function");
    assert.equal(typeof runDemo, "function");
    assert.equal(TOOL_VERSION, ${JSON.stringify(expectedVersion)});
  `]);

  run(process.execPath, ["-e", `
    const assert = require("node:assert/strict");
    assert.equal(require("@sakimyto/hedateru/package.json").version, ${JSON.stringify(expectedVersion)});
  `]);

  console.log(`Consumer smoke passed for ${pkg.name}@${expectedVersion} on Node ${process.version}${published ? ` (published: ${distTag})` : ""}`);
} finally {
  try {
    rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  } catch (error) {
    console.error("Consumer smoke cleanup failed", error);
  }
}
