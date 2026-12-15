// SPDX-License-Identifier: MIT
// stdio MCP server. Reads newline-delimited JSON-RPC (or Content-Length frames) and answers in kind.
import { Buffer } from "node:buffer";
import { parseHedateruConfig } from "./config.ts";
import { discoverProjectSources } from "./discover.ts";
import { runDemo } from "./demo.ts";
import { packHedateruOfp } from "./ofp.ts";
import { DEFAULT_BUDGET_MS, HedateruOracleEngine, parseHttpOrigin } from "./oracle.ts";
import { TOOL_NAME, TOOL_VERSION, exitCodeOf } from "./types.ts";

type Json = Record<string, unknown>;
export type Framing = "newline" | "content-length";

export const MAX_HEADER_BYTES = 1024;
export const MAX_MESSAGE_BYTES = 1024 * 1024;

const TOOLS = [
  {
    name: "hedateru_verify",
    description:
      "Probe a running app for cross-tenant, unauthenticated, storage, write and shared-cache leaks with per-run canaries. Keeps a session per (session, origin) so a later call reports delta.fixed / remaining / newlyIntroduced.",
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

export type FrameEvent = { readonly kind: "message"; readonly framing: Framing; readonly text: string } | { readonly kind: "error"; readonly framing: Framing };

const HEADER_START = /^\s*content-(?:length|type)\s*:/i;
const HEADER_TOKEN = /content-length\s*:/i;
const HEADER_LINE = /^\s*([A-Za-z-]+)\s*:\s*(.*?)\s*$/;

/**
 * Splits a byte stream into JSON-RPC messages with bounded memory. A bad or oversized frame
 * yields one "error" event, then the reader skips to the next `Content-Length:` header (or the
 * next newline), so later valid requests still get answered.
 */
export function createFrameReader(emit: (event: FrameEvent) => void): { push(chunk: Buffer): void; end(): void } {
  let buffer = Buffer.alloc(0);
  let resync: Framing | null = null;
  /** After a framing error, until the next good frame: a header candidate that fails is skipped silently. */
  let recovering = false;

  const isValidContentLengthValue = (raw: string) => /^\d{1,10}$/.test(raw) && Number(raw) <= MAX_MESSAGE_BYTES;

  const contentLength = (header: string): number | null => {
    let length: number | null = null;
    for (const line of header.split("\r\n")) {
      const m = HEADER_LINE.exec(line);
      if (!m) return null;
      if (m[1]!.toLowerCase() !== "content-length") continue;
      if (length !== null || !isValidContentLengthValue(m[2]!)) return null;
      length = Number(m[2]);
    }
    return length;
  };

  /**
   * Detect an unterminated malformed-length header line immediately followed by a new header or
   * JSON body (`Content-Length: nope\r\nContent-Length: 40\r\n\r\n...` or `Content-Length: nope\n{...}`).
   * Returns the byte offset of the recovery boundary when found.
   */
  const unterminatedBoundary = (atEof: boolean): number | null => {
    const cap = Math.min(buffer.length, MAX_HEADER_BYTES + 4);
    let offset = 0;
    let lineIndex = 0;
    let sawBadLength = false;
    while (offset < cap) {
      const nl = buffer.indexOf(0x0a, offset);
      if (nl < 0 || nl >= cap) {
        if (lineIndex > 0 && sawBadLength) {
          const rest = buffer.subarray(offset, cap).toString("latin1");
          if (/^\s*\{/.test(rest) || (atEof && rest.trim().length > 0 && !HEADER_LINE.test(rest))) return offset;
        }
        return null;
      }
      const lineEnd = nl > offset && buffer[nl - 1] === 0x0d ? nl - 1 : nl;
      const line = buffer.subarray(offset, lineEnd).toString("latin1");
      if (line.length === 0) return null; // normal header block blank line (\r\n\r\n or \n\n)
      const parsed = HEADER_LINE.exec(line);
      if (lineIndex > 0 && sawBadLength && (HEADER_START.test(line) || /^\s*\{/.test(line))) return offset;
      if (!parsed) return null;
      if (parsed[1]!.toLowerCase() === "content-length" && !isValidContentLengthValue(parsed[2]!)) {
        sawBadLength = true;
      }
      offset = nl + 1;
      lineIndex++;
    }
    return null;
  };

  /**
   * When a `\r\n\r\n` delimiter belongs to a later valid frame after a valid-number header that missed
   * its blank line and spilled over its own body (e.g. `Content-Length: 38\r\n{body}\nContent-Length: 38\r\n\r\n`),
   * return the byte offset of that later `HEADER_START` so only the corrupted earlier frame is dropped.
   */
  const spilledHeaderBoundary = (end: number): number | null => {
    let offset = 0;
    let sawNonHeader = false;
    while (offset < end) {
      const nl = buffer.indexOf(0x0a, offset);
      const next = nl >= 0 && nl < end ? nl + 1 : end;
      const lineEnd = next > offset && buffer[next - 1] === 0x0a ? (next - 1 > offset && buffer[next - 2] === 0x0d ? next - 2 : next - 1) : next;
      const line = buffer.subarray(offset, lineEnd).toString("latin1");
      if (!HEADER_LINE.test(line)) sawNonHeader = true;
      else if (sawNonHeader && HEADER_START.test(line)) return offset;
      offset = next;
    }
    return null;
  };

  const fail = (framing: Framing, drop: number, token: number) => {
    // A false header inside a rejected body must not cost the real frame behind it: skip only its token.
    if (recovering && framing === "content-length") drop = token;
    else emit({ kind: "error", framing });
    buffer = buffer.subarray(drop);
    resync = framing;
    recovering = true;
  };

  const drain = (atEof = false) => {
    for (;;) {
      if (resync === "content-length") {
        const at = buffer.toString("latin1").search(HEADER_TOKEN);
        if (at < 0) {
          buffer = buffer.subarray(Math.max(0, buffer.length - 32)); // keep a possibly split token
          return;
        }
        buffer = buffer.subarray(at);
        resync = null;
      } else if (resync === "newline") {
        const newline = buffer.indexOf(0x0a);
        if (newline < 0) {
          buffer = Buffer.alloc(0);
          return;
        }
        buffer = buffer.subarray(newline + 1);
        resync = null;
      }
      if (!buffer.length) return;
      const start = HEADER_START.exec(buffer.subarray(0, 128).toString("latin1"));
      if (start) {
        const dropTo = unterminatedBoundary(atEof);
        if (dropTo !== null) {
          if (!recovering) emit({ kind: "error", framing: "content-length" });
          buffer = buffer.subarray(dropTo);
          recovering = true;
          continue;
        }
        // Only the first (MAX_HEADER_BYTES + 4) bytes can host a header <= MAX_HEADER_BYTES ending in "\r\n\r\n".
        const end = buffer.indexOf("\r\n\r\n");
        if (end < 0 ? buffer.length >= MAX_HEADER_BYTES + 4 : end > MAX_HEADER_BYTES) {
          fail("content-length", start[0].length, start[0].length);
          continue;
        }
        if (end < 0) return;
        const length = contentLength(buffer.subarray(0, end).toString("latin1"));
        if (length === null || length > MAX_MESSAGE_BYTES) {
          const spilled = spilledHeaderBoundary(end);
          if (spilled !== null) {
            if (!recovering) emit({ kind: "error", framing: "content-length" });
            buffer = buffer.subarray(spilled);
            recovering = true;
            continue;
          }
          fail("content-length", end + 4, start[0].length);
          continue;
        }
        if (buffer.length < end + 4 + length) return;
        emit({ kind: "message", framing: "content-length", text: buffer.subarray(end + 4, end + 4 + length).toString("utf8") });
        recovering = false;
        buffer = buffer.subarray(end + 4 + length);
        continue;
      }
      const newline = buffer.indexOf(0x0a);
      if (newline < 0 ? buffer.length > MAX_MESSAGE_BYTES : newline > MAX_MESSAGE_BYTES) {
        if (newline < 0) fail("newline", buffer.length, 0);
        else fail("newline", 0, 0);
        continue;
      }
      if (newline < 0) return;
      const line = buffer.subarray(0, newline).toString("utf8").trim();
      buffer = buffer.subarray(newline + 1);
      if (line) {
        emit({ kind: "message", framing: "newline", text: line });
        recovering = false;
      }
    }
  };

  return {
    push(chunk) {
      buffer = Buffer.concat([buffer, chunk]);
      drain(false);
    },
    end() {
      drain(true);
      const rest = buffer.toString("utf8").trim();
      buffer = Buffer.alloc(0);
      if (!rest || resync) return;
      // A last newline-delimited message may lack its "\n"; anything else left over is a truncated frame.
      if (HEADER_START.test(rest)) emit({ kind: "error", framing: "content-length" });
      else emit({ kind: "message", framing: "newline", text: rest });
    },
  };
}

class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
  }
}

export async function runMcpServer(input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stdout): Promise<void> {
  /** One engine per (session name, origin): deltas from different apps never mix. */
  const sessions = new Map<string, HedateruOracleEngine>();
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
        const origin = parseHttpOrigin(args.baseUrl);
        if (!origin) throw new RpcError(-32602, "Invalid params: baseUrl must be an http(s) URL with a host");
        const parsed = parseHedateruConfig(args.config);
        const budget = args.budgetMs === undefined ? DEFAULT_BUDGET_MS : Number(args.budgetMs);
        const errors = [...(parsed.ok ? [] : parsed.errors), ...(Number.isSafeInteger(budget) && budget > 0 ? [] : ["budgetMs: expected a positive integer"])];
        if (errors.length || !parsed.ok) return toolResult({ exitCode: 2, errors }, true);
        const key = JSON.stringify([typeof args.session === "string" && args.session ? args.session : "default", origin]);
        const engine = sessions.get(key) ?? new HedateruOracleEngine();
        sessions.set(key, engine);
        const sources = typeof args.sourceDir === "string" ? discoverProjectSources(args.sourceDir) : undefined;
        const report = await engine.verify({ baseUrl: origin, config: parsed.value, budgetMs: budget, ...(sources ? { sources } : {}) });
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
        throw new RpcError(-32602, "Unknown tool");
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
          return reply(await callTool(p.name, (p.arguments && typeof p.arguments === "object" ? p.arguments : {}) as Json));
        } catch (error) {
          if (error instanceof RpcError) return fail(error.code, error.message);
          return reply(toolResult({ exitCode: 3, error: "internal error" }, true));
        }
      }
      default:
        return fail(-32601, "Method not found");
    }
  };

  // Every reply, framing errors included, goes through one queue so answers keep request order.
  const reader = createFrameReader((event) => {
    if (event.kind === "error") {
      queue = queue.then(() => send(event.framing, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }));
      return;
    }
    let message: unknown;
    try {
      message = JSON.parse(event.text);
    } catch {
      queue = queue.then(() => send(event.framing, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }));
      return;
    }
    queue = queue.then(() => handle(event.framing, message)).catch(() => undefined);
  });

  await new Promise<void>((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      reader.end();
      resolve();
    };
    input.on("data", (chunk: Buffer | string) => reader.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk));
    input.on("end", finish);
    input.on("close", finish);
  });
  await queue;
}
