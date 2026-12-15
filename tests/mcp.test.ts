import { afterAll, beforeAll, expect, test } from "bun:test";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { startDemoApp, type DemoApp } from "../src/index.ts";
import { CLI, ROOT, ensureBuilt } from "./helpers.ts";

let app: DemoApp;
let child: ChildProcessWithoutNullStreams;
let stdout = "";
const waiters = new Map<number, (message: Record<string, any>) => void>();

beforeAll(async () => {
  ensureBuilt();
  app = await startDemoApp("faulty");
  child = spawn("node", [CLI, "mcp"], { cwd: ROOT });
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
    let newline: number;
    while ((newline = stdout.indexOf("\n")) >= 0) {
      const message = JSON.parse(stdout.slice(0, newline));
      stdout = stdout.slice(newline + 1);
      waiters.get(message.id)?.(message);
    }
  });
});

afterAll(async () => {
  child.kill();
  await app.close();
});

let nextId = 1;
function call(method: string, params?: unknown): Promise<Record<string, any>> {
  const id = nextId++;
  return new Promise((resolve) => {
    waiters.set(id, resolve);
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });
}

test("stdio MCP: initialize, list tools, verify faulty then repaired with a session delta", async () => {
  const init = await call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } });
  expect(init.result.serverInfo).toEqual({ name: "hedateru", version: "0.1.0" });
  expect(init.result.capabilities.tools).toBeDefined();
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);

  const list = await call("tools/list");
  expect(list.result.tools.map((t: { name: string }) => t.name)).toEqual(["hedateru_verify", "hedateru_demo", "hedateru_feedback_pack"]);

  const config = app.config(["get-doc", "storage-object"]);
  const faulty = await call("tools/call", { name: "hedateru_verify", arguments: { baseUrl: app.baseUrl, config } });
  const first = faulty.result.structuredContent;
  expect(first.exitCode).toBe(1);
  expect(first.report.rootCauses.map((r: { code: string }) => r.code).sort()).toEqual([
    "CROSS_TENANT_READ_LEAK",
    "STORAGE_CROSS_TENANT_LEAK",
    "UNAUTH_READ_LEAK",
  ]);
  expect(JSON.parse(faulty.result.content[0].text)).toEqual(first);

  app.setMode("repaired");
  const repaired = await call("tools/call", { name: "hedateru_verify", arguments: { baseUrl: app.baseUrl, config } });
  const second = repaired.result.structuredContent;
  expect(second.exitCode).toBe(0);
  expect([...second.report.delta.fixed].sort()).toEqual(first.report.rootCauses.map((r: { id: string }) => r.id).sort());
  expect(second.report.delta.remaining).toEqual([]);

  const pack = await call("tools/call", { name: "hedateru_feedback_pack", arguments: { report: first.report } });
  expect(pack.result.structuredContent.capsule.schema).toBe("ofp/1");

  const badUrl = await call("tools/call", { name: "hedateru_verify", arguments: { baseUrl: "file:///etc", config: {} } });
  expect(badUrl.error.code).toBe(-32602);
  const badConfig = await call("tools/call", { name: "hedateru_verify", arguments: { baseUrl: app.baseUrl, config: {} } });
  expect(badConfig.result.isError).toBe(true);
  expect(badConfig.result.structuredContent.exitCode).toBe(2);

  const unknown = await call("nope/method");
  expect(unknown.error.code).toBe(-32601);
});

test("stdio MCP also answers Content-Length frames and exits when stdin ends", async () => {
  const framed = spawn("node", [CLI, "mcp"], { cwd: ROOT });
  let out = "";
  framed.stdout.on("data", (c) => (out += c));
  const body = JSON.stringify({ jsonrpc: "2.0", id: 7, method: "ping" });
  framed.stdin.end(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
  const code = await new Promise((done) => framed.on("close", done));
  expect(code).toBe(0);
  expect(out).toBe(`Content-Length: 36\r\n\r\n${JSON.stringify({ jsonrpc: "2.0", id: 7, result: {} })}`);
});
