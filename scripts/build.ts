import { chmodSync, existsSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const DIST_DIR = join(ROOT, "dist");
const TSC_BIN = createRequire(import.meta.url).resolve("typescript/bin/tsc");

if (existsSync(DIST_DIR)) {
  rmSync(DIST_DIR, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}

const tscRes = spawnSync(process.execPath, [TSC_BIN, "-p", join(ROOT, "tsconfig.build.json")], {
  cwd: ROOT,
  stdio: "inherit",
});
if (tscRes.error) throw tscRes.error;
if (tscRes.status !== 0) {
  process.exit(tscRes.status ?? 1);
}

const cliPath = join(DIST_DIR, "cli.js");
if (!existsSync(cliPath)) {
  console.error("Build failed: dist/cli.js not generated");
  process.exit(1);
}

const cliHead = readFileSync(cliPath, "utf8").split("\n")[0] ?? "";
if (!cliHead.startsWith("#!/usr/bin/env node")) {
  console.error(`Expected dist/cli.js shebang #!/usr/bin/env node, got: ${cliHead}`);
  process.exit(1);
}
chmodSync(cliPath, 0o755);

const files = readdirSync(DIST_DIR);
let totalBytes = 0;
for (const f of files) {
  totalBytes += statSync(join(DIST_DIR, f)).size;
}
console.log(JSON.stringify({ built: true, fileCount: files.length, totalBytes }, null, 2));
