import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startDemoApp, type DemoApp } from "../src/index.ts";
import { ROOT, ensureBuilt, runCli } from "./helpers.ts";

let app: DemoApp;
let dir: string;
let configPath: string;

beforeAll(async () => {
  ensureBuilt();
  app = await startDemoApp("faulty");
  dir = mkdtempSync(join(tmpdir(), "hedateru-cli-"));
  configPath = join(dir, "config.json");
  writeFileSync(configPath, JSON.stringify(app.config()));
});
afterAll(async () => {
  await app.close();
  rmSync(dir, { recursive: true, force: true });
});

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

  test("verify exits 1 on a leaking app, 0 once repaired, 3 when unreachable", async () => {
    app.setMode("faulty");
    const leaking = await runCli(["verify", app.baseUrl, "--config", configPath]);
    expect(leaking.code).toBe(1);
    const report = JSON.parse(leaking.stdout);
    expect(report.summary.errorCount).toBe(7);
    writeFileSync(join(dir, "report.json"), leaking.stdout);

    app.setMode("repaired");
    const clean = await runCli(["verify", app.baseUrl, "--config", configPath, "--format", "pretty"]);
    expect(clean.code).toBe(0);
    expect(clean.stdout).toContain("✓ no cross-tenant");

    const gone = await runCli(["verify", "http://127.0.0.1:9", "--config", configPath, "--budget", "500"]);
    expect(gone.code).toBe(3);
    expect(JSON.parse(gone.stdout).partial).toBe(true);
  });

  test("feedback pack turns a report into a capsule, and rejects a bad capsule with exit 2", async () => {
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
  });

  test.each([
    [["verify", "http://127.0.0.1:1"]], // missing --config
    [["verify", "ftp://x", "--config", "c.json"]],
    [["verify", "http://127.0.0.1:1", "--config", "/no/such/file.json"]],
    [["verify", "http://127.0.0.1:1", "--config", "c.json", "--budget", "-5"]],
    [["demo", "--format", "yaml"]],
    [["demo", "--wat"]],
    [["demo", "extra"]],
    [["feedback", "unpack", "x.json"]],
    [["frobnicate"]],
    [[]],
  ])("rejects bad input %j with exit 2", async (args) => {
    const { code, stderr } = await runCli(args);
    expect(code).toBe(2);
    expect(stderr).toContain("Usage:");
  });

  test("invalid config is exit 2 with the reason", async () => {
    writeFileSync(join(dir, "bad-config.json"), JSON.stringify({ principals: {}, targets: [], extra: 1 }));
    const { code, stderr } = await runCli(["verify", app.baseUrl, "--config", join(dir, "bad-config.json")]);
    expect(code).toBe(2);
    expect(stderr).toContain('config: unknown key "extra"');
  });

  test("version, --help and doctor", async () => {
    expect((await runCli(["--version"])).stdout).toBe("0.1.0\n");
    expect((await runCli(["-v"])).stdout).toBe("0.1.0\n");
    expect((await runCli(["--help"])).stdout).toContain("hedateru verify <url>");
    const doctor = await runCli(["doctor"]);
    expect(doctor.code).toBe(0);
    expect(JSON.parse(doctor.stdout).ok).toBe(true);
  });
});
