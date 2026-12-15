// SPDX-License-Identifier: MIT
// stdio MCP server. Reads newline-delimited JSON-RPC (or Content-Length frames) and answers in kind.
import { Buffer } from "node:buffer";
import { parseHedateruConfig } from "./config.ts";
import { discoverProjectSources } from "./discover.ts";
import { runDemo } from "./demo.ts";
import { packHedateruOfp } from "./ofp.ts";
import { DEFAULT_BUDGET_MS, HedateruOracleEngine } from "./oracle.ts";
import { TOOL_NAME, TOOL_VERSION, exitCodeOf } from "./types.ts";

type Json = Record<string, unknown>;
type Framing = "newline" | "content-length";

const TOOLS = [
  {
    name: "hedateru_verify",
    description:
      "Probe a running app for cross-tenant, unauthenticated, storage, write and shared-cache leaks with per-run canaries. Keeps a session so a later call reports delta.fixed / remaining / newlyIntroduced.",
    inputSchema: {
      type: "object",
      properties: {
        baseUrl: { type: "string", description: "http(s) origin of the app under test" },
        config: { type: "object", description: "hedateru probe config: { principals, targets }" },
        budgetMs: { type: "integer", minimum: 1, description: `Per-request timeout. Default ${DEFAULT_BUDGET_MS}.` },
        sourceDir: { type: "string", description: "Project root to map findings to file:line" },
        session: { type: "string", description: "Delta session name. Default \"default\"." },
      },
      required: ["baseUrl", "config"],
      additionalProperties: false,
    },
  },
  {
    name: "hedateru_demo",
    description: "Run the built-in faulty -> still-broken -> repaired demo and return the 1 -> 1 -> 0 proof.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "hedateru_feedback_pack",
    description: "Pack a hedateru verify report into a zero-secret ofp/1 capsule (enums, counts and a hash only).",
    inputSchema: { type: "object", properties: { report: { type: "object" } }, required: ["report"], additionalProperties: false },
  },
] as const;

export async function runMcpServer(input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stdout): Promise<void> {
  const sessions = new Map<string, HedateruOracleEngine>();
  let buffer = Buffer.alloc(0);
  let queue = Promise.resolve();

  const send = (framing: Framing, message: Json) => {
    const body = JSON.stringify(message);
    output.write(framing === "newline" ? `${body}\n` : `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
  };

  const toolResult = (payload: unknown, isError = false) => ({
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    ...(isError ? { isError: true } : {}),
  });

  const callTool = async (name: unknown, args: Json) => {
    switch (name) {
      case "hedateru_verify": {
        const baseUrl = typeof args.baseUrl === "string" && /^https?:\/\//.test(args.baseUrl) ? args.baseUrl : null;
        const parsed = parseHedateruConfig(args.config);
        const budget = args.budgetMs === undefined ? DEFAULT_BUDGET_MS : Number(args.budgetMs);
        const errors = [...(baseUrl ? [] : ["baseUrl: expected an http(s) URL"]), ...(parsed.ok ? [] : parsed.errors), ...(Number.isSafeInteger(budget) && budget > 0 ? [] : ["budgetMs: expected a positive integer"])];
        if (errors.length || !parsed.ok || !baseUrl) return toolResult({ exitCode: 2, errors }, true);
        const session = typeof args.session === "string" && args.session ? args.session : "default";
        const engine = sessions.get(session) ?? new HedateruOracleEngine();
        sessions.set(session, engine);
        const sources = typeof args.sourceDir === "string" ? discoverProjectSources(args.sourceDir) : undefined;
        const report = await engine.verify({ baseUrl, config: parsed.value, budgetMs: budget, ...(sources ? { sources } : {}) });
        return toolResult({ exitCode: exitCodeOf(report), report });
      }
      case "hedateru_demo": {
        const result = await runDemo();
        return toolResult({ exitCode: result.ok ? 0 : 1, ...result }, !result.ok);
      }
      case "hedateru_feedback_pack": {
        const packed = packHedateruOfp(args.report);
        return packed.ok ? toolResult({ exitCode: 0, capsule: packed.value }) : toolResult({ exitCode: 2, errors: packed.errors }, true);
      }
      default:
        return null;
    }
  };

  const handle = async (framing: Framing, message: unknown) => {
    if (!message || typeof message !== "object" || Array.isArray(message)) {
      return send(framing, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } });
    }
    const { id, method, params } = message as Json;
    if (id === undefined || id === null) return; // notifications get no answer
    const reply = (result: unknown) => send(framing, { jsonrpc: "2.0", id, result });
    const fail = (code: number, msg: string) => send(framing, { jsonrpc: "2.0", id, error: { code, message: msg } });
    const p = (params && typeof params === "object" ? params : {}) as Json;
    switch (method) {
      case "initialize":
        return reply({
          protocolVersion: typeof p.protocolVersion === "string" ? p.protocolVersion : "2025-06-18",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: TOOL_NAME, version: TOOL_VERSION },
        });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: TOOLS });
      case "tools/call": {
        try {
          const result = await callTool(p.name, (p.arguments && typeof p.arguments === "object" ? p.arguments : {}) as Json);
          return result ? reply(result) : fail(-32602, `Unknown tool: ${String(p.name)}`);
        } catch (error) {
          return reply(toolResult({ exitCode: 3, error: error instanceof Error ? error.message : String(error) }, true));
        }
      }
      default:
        return fail(-32601, `Method not found: ${String(method)}`);
    }
  };

  const enqueue = (framing: Framing, text: string) => {
    let message: unknown;
    try {
      message = JSON.parse(text);
    } catch {
      send(framing, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }
    queue = queue.then(() => handle(framing, message)).catch(() => undefined);
  };

  const drain = () => {
    for (;;) {
      const head = buffer.subarray(0, 64).toString("utf8");
      if (/^\s*Content-Length:/i.test(head)) {
        const end = buffer.indexOf("\r\n\r\n");
        if (end < 0) return;
        const length = Number(/Content-Length:\s*(\d+)/i.exec(buffer.subarray(0, end).toString("utf8"))?.[1]);
        if (!Number.isFinite(length) || buffer.length < end + 4 + length) return;
        enqueue("content-length", buffer.subarray(end + 4, end + 4 + length).toString("utf8"));
        buffer = buffer.subarray(end + 4 + length);
        continue;
      }
      const newline = buffer.indexOf("\n");
      if (newline < 0) return;
      const line = buffer.subarray(0, newline).toString("utf8").trim();
      buffer = buffer.subarray(newline + 1);
      if (line) enqueue("newline", line);
    }
  };

  await new Promise<void>((resolve) => {
    input.on("data", (chunk: Buffer | string) => {
      buffer = Buffer.concat([buffer, typeof chunk === "string" ? Buffer.from(chunk) : chunk]);
      drain();
    });
    input.on("end", resolve);
    input.on("close", resolve);
  });
  await queue;
}
