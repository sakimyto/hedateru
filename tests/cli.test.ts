import { beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startDemoApp, type DemoApp, type DemoMode } from "../src/index.ts";
import { ROOT, ensureBuilt, runCli } from "./helpers.ts";

beforeAll(() => ensureBuilt());

/** Every test owns its app, config file and temp dir: no test reads another test's output. */
async function fixture<T>(mode: DemoMode, fn: (f: { app: DemoApp; dir: string; configPath: string }) => Promise<T>): Promise<T> {
  const app = await startDemoApp(mode);
  const dir = mkdtempSync(join(tmpdir(), "hedateru-cli-"));
  const configPath = join(dir, "config.json");
  writeFileSync(configPath, JSON.stringify(app.config()));
  try {
    return await fn({ app, dir, configPath });
  } finally {
    await app.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("built CLI (node dist/cli.js)", () => {
  test("shebang is line 1", () => {
    expect(readFileSync(join(ROOT, "dist", "cli.js"), "utf8").split("\n")[0]).toBe("#!/usr/bin/env node");
  });

  test("demo --format json proves 1 -> 1 -> 0 and exits 0", async () => {
    const { code, stdout, stderr } = await runCli(["demo", "--format", "json"]);
    expect(stderr).toBe("");
    expect(code).toBe(0);
    const result = JSON.parse(stdout);
    expect(result.ok).toBe(true);
    expect(result.counts).toEqual([1, 1, 0]);
    expect(result.stages[2].delta.fixed).toEqual([result.id]);
  });

  test("demo --format pretty", async () => {
    const { code, stdout } = await runCli(["demo", "--format", "pretty"]);
    expect(code).toBe(0);
    expect(stdout).toContain("1 → 1 → 0");
  });

  test("verify exits 1 on a leaking app, 0 once repaired, 3 when unreachable", () =>
    fixture("faulty", async ({ app, configPath }) => {
      const leaking = await runCli(["verify", app.baseUrl, "--config", configPath]);
      expect(leaking.code).toBe(1);
      expect(JSON.parse(leaking.stdout).summary.errorCount).toBe(7);

      app.setMode("repaired");
      const clean = await runCli(["verify", app.baseUrl, "--config", configPath, "--format", "pretty"]);
      expect(clean.code).toBe(0);
      expect(clean.stdout).toContain("✓ no cross-tenant");

      const gone = await runCli(["verify", "http://127.0.0.1:9", "--config", configPath, "--budget", "500"]);
      expect(gone.code).toBe(3);
      expect(JSON.parse(gone.stdout).partial).toBe(true);
    }));

  test("feedback pack turns a report into a capsule, and rejects a bad capsule with exit 2", () =>
    fixture("faulty", async ({ app, dir, configPath }) => {
      const leaking = await runCli(["verify", app.baseUrl, "--config", configPath]);
      writeFileSync(join(dir, "report.json"), leaking.stdout);
      const packed = await runCli(["feedback", "pack", join(dir, "report.json")]);
      expect(packed.code).toBe(0);
      const capsule = JSON.parse(packed.stdout);
      expect(capsule.schema).toBe("ofp/1");
      writeFileSync(join(dir, "capsule.json"), packed.stdout);
      const reread = await runCli(["feedback", "pack", join(dir, "capsule.json"), "--format", "pretty"]);
      expect(reread.code).toBe(0);
      expect(reread.stdout).toContain(capsule.reproHash);

      writeFileSync(join(dir, "bad.json"), JSON.stringify({ ...capsule, note: "see https://x.example" }));
      const bad = await runCli(["feedback", "pack", join(dir, "bad.json")]);
      expect(bad.code).toBe(2);
      expect(bad.stderr).toContain("contains a url");
      expect(bad.stderr).not.toContain("x.example");
    }));

  test.each([
    [["verify", "http://127.0.0.1:1"]], // missing --config
    [["verify", "ftp://x", "--config", "c.json"]],
    [["verify", "http://127.0.0.1:1", "--config", "/no/such/file.json"]],
    [["demo", "--format", "yaml"]],
    [["demo", "--wat"]],
    [["demo", "extra"]],
    [["feedback", "unpack", "x.json"]],
    [["frobnicate"]],
    [["help", "--wat"]], // L2
    [["--help", "extra"]],
    [[]],
  ])("L2: rejects bad input %j with exit 2", async (args) => {
    const { code, stderr } = await runCli(args);
    expect(code).toBe(2);
    expect(stderr).toContain("Usage:");
  });

  test("L3: a negative --budget is rejected on its own, with an otherwise valid config", () =>
    fixture("repaired", async ({ app, configPath }) => {
      const ok = await runCli(["verify", app.baseUrl, "--config", configPath, "--budget", "2000"]);
      expect(ok.code).toBe(0);
      const bad = await runCli(["verify", app.baseUrl, "--config", configPath, "--budget", "-5"]);
      expect(bad.code).toBe(2);
      expect(bad.stderr).toContain("--budget must be a positive integer");
      expect(bad.stdout).toBe("");
    }));

  test("invalid config is exit 2 with the reason", () =>
    fixture("faulty", async ({ app, dir }) => {
      writeFileSync(join(dir, "bad-config.json"), JSON.stringify({ principals: {}, targets: [], extra: 1 }));
      const { code, stderr } = await runCli(["verify", app.baseUrl, "--config", join(dir, "bad-config.json")]);
      expect(code).toBe(2);
      expect(stderr).toContain("config: 1 unknown key");
    }));

  test("version, --help and doctor", async () => {
    expect((await runCli(["--version"])).stdout).toBe("0.1.0\n");
    expect((await runCli(["-v"])).stdout).toBe("0.1.0\n");
    expect((await runCli(["--help"])).stdout).toContain("hedateru verify <url>");
    const doctor = await runCli(["doctor"]);
    expect(doctor.code).toBe(0);
    expect(doctor.stderr).toBe("");
    expect(JSON.parse(doctor.stdout).ok).toBe(true);
  });
});
