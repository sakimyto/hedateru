#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { Buffer } from "node:buffer";
import { statSync } from "node:fs";
import { resolve } from "node:path";
import { readBoundedFile } from "./bounded-read.ts";
import { parseHedateruConfig } from "./config.ts";
import { openMemoryDatabase } from "./demo-app.ts";
import { runDemo, type DemoResult } from "./demo.ts";
import { discoverProjectSources } from "./discover.ts";
import { runMcpServer } from "./mcp.ts";
import { OFP_MAX_BYTES, packHedateruOfp, parseHedateruOfp, type HedateruOfp } from "./ofp.ts";
import { DEFAULT_BUDGET_MS, HedateruOracleEngine, parseHttpOrigin } from "./oracle.ts";
import { TOOL_VERSION, exitCodeOf, type ExitCode, type VerifyReport } from "./types.ts";

const USAGE = `hedateru ${TOOL_VERSION}: prove tenant isolation on a running app with per-run canaries.

Usage:
  hedateru verify <url> --config <file.json> [--source <dir>] [--budget <ms>] [--format json|pretty]
  hedateru demo [--format json|pretty]
  hedateru feedback pack <report-or-capsule.json> [--format json|pretty]
  hedateru mcp
  hedateru doctor [--format json|pretty]
  hedateru version | --version | -v
  hedateru --help

Exit codes: 0 clean, 1 confirmed leak, 2 invalid input, 3 incomplete (no confirmed leak).
`;

export const MAX_CONFIG_BYTES = 256 * 1024;
export const MAX_REPORT_BYTES = 1024 * 1024;

/** Messages name the flag or file role, never a value the user passed: those can hold tokens or URLs. */
class UsageError extends Error {}

type Format = "json" | "pretty";

function parseArgs(args: readonly string[], valueFlags: readonly string[]): { positionals: string[]; flags: Map<string, string> } {
  const positionals: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (!arg.startsWith("-")) {
      positionals.push(arg);
      continue;
    }
    const [name, inline] = arg.includes("=") ? [arg.slice(0, arg.indexOf("=")), arg.slice(arg.indexOf("=") + 1)] : [arg, undefined];
    if (!valueFlags.includes(name)) throw new UsageError("Unknown flag");
    if (flags.has(name)) throw new UsageError(`Duplicate flag: ${name}`);
    const value = inline ?? args[++i];
    if (value === undefined || value === "" || (inline === undefined && value.startsWith("--"))) throw new UsageError(`${name} needs a value`);
    flags.set(name, value);
  }
  return { positionals, flags };
}

function formatOf(flags: Map<string, string>): Format {
  const format = flags.get("--format") ?? "json";
  if (format !== "json" && format !== "pretty") throw new UsageError("--format must be json or pretty");
  return format;
}

function expectPositionals(positionals: string[], count: number, what: string) {
  if (positionals.length !== count) throw new UsageError(`Expected ${what}`);
}

function readTextFile(path: string, what: string, maxBytes: number): string {
  const read = readBoundedFile(resolve(path), maxBytes);
  if (!read.ok) {
    throw new UsageError(read.reason === "too-large" ? `${what} file exceeds ${maxBytes} bytes` : read.reason === "not-a-file" ? `${what} is not a regular file` : `Cannot read the ${what} file`);
  }
  return read.text;
}

function parseJson(text: string, what: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new UsageError(`${what} file is not valid JSON`);
  }
}

function print(format: Format, payload: unknown, pretty: () => string) {
  process.stdout.write(format === "json" ? `${JSON.stringify(payload, null, 2)}\n` : `${pretty()}\n`);
}

async function verify(args: readonly string[]): Promise<ExitCode> {
  const { positionals, flags } = parseArgs(args, ["--config", "--source", "--budget", "--format"]);
  const format = formatOf(flags);
  expectPositionals(positionals, 1, "one <url>");
  const baseUrl = parseHttpOrigin(positionals[0]);
  if (!baseUrl) throw new UsageError("<url> must be an http(s) URL with a host and no credentials");
  const configPath = flags.get("--config");
  if (!configPath) throw new UsageError("verify needs --config <file.json>");
  const parsed = parseHedateruConfig(parseJson(readTextFile(configPath, "config", MAX_CONFIG_BYTES), "config"));
  if (!parsed.ok) throw new UsageError(`Invalid config:\n  ${parsed.errors.join("\n  ")}`);
  const budgetFlag = flags.get("--budget");
  const budgetMs = budgetFlag === undefined ? DEFAULT_BUDGET_MS : Number(budgetFlag);
  if (!Number.isSafeInteger(budgetMs) || budgetMs <= 0) throw new UsageError("--budget must be a positive integer of ms");
  const sourceDir = flags.get("--source");
  if (sourceDir !== undefined && !statSync(sourceDir, { throwIfNoEntry: false })?.isDirectory()) throw new UsageError("--source is not a directory");
  const sources = sourceDir === undefined ? undefined : discoverProjectSources(resolve(sourceDir));
  const report = await new HedateruOracleEngine().verify({ baseUrl, config: parsed.value, budgetMs, ...(sources ? { sources } : {}) });
  print(format, report, () => prettyReport(baseUrl, report));
  return exitCodeOf(report);
}

function prettyReport(baseUrl: string, report: VerifyReport): string {
  const lines = [`hedateru ${TOOL_VERSION}  verify ${baseUrl}`];
  for (const cause of report.rootCauses) {
    const w = cause.witness;
    lines.push(`✗ ${cause.code}  ${cause.target.id}  ${cause.target.method} ${cause.target.path}`);
    lines.push(`    seen by ${[w.principal, ...(cause.alsoReproducedBy ?? [])].join(", ")} at ${w.match.location}${w.match.depth === null ? "" : ` depth ${w.match.depth}`} (HTTP ${w.response.status})`);
    if (cause.sourceHint) lines.push(`    source ${cause.sourceHint}`);
    lines.push(`    fix ${cause.fixHint}`);
  }
  for (const gap of report.incomplete) lines.push(`? ${gap.targetId}  ${gap.variant}: ${gap.reason}`);
  if (!report.rootCauses.length && !report.partial) lines.push("✓ no cross-tenant, unauthenticated, storage, write or cache leak observed");
  lines.push(`checks ${report.summary.checksRun} · leaks ${report.summary.errorCount} · incomplete ${report.summary.incompleteCount} · exit ${exitCodeOf(report)}`);
  return lines.join("\n");
}

async function demo(args: readonly string[]): Promise<ExitCode> {
  const { positionals, flags } = parseArgs(args, ["--format"]);
  const format = formatOf(flags);
  expectPositionals(positionals, 0, "no arguments");
  const result = await runDemo();
  print(format, result, () => prettyDemo(result));
  return result.ok ? 0 : 1;
}

function prettyDemo(result: DemoResult): string {
  const lines = ["hedateru demo: a Server Action reads through service_role while the RLS helper stays tenant-scoped"];
  for (const stage of result.stages) {
    const d = stage.delta;
    const note = !d ? result.code : d.fixed.length ? `fixed ${d.fixed.join(", ")}` : `remaining ${d.remaining.join(", ")}`;
    lines.push(`  ${stage.mode.padEnd(13)} ${stage.errorCount}  ${note}`);
  }
  lines.push(result.ok ? `✓ ${result.counts.join(" → ")}: the leak is caught, survives the cosmetic edit, and clears only after the real fix` : `✗ ${result.failure}`);
  return lines.join("\n");
}

function feedback(args: readonly string[]): ExitCode {
  const { positionals, flags } = parseArgs(args, ["--format"]);
  const format = formatOf(flags);
  if (positionals[0] !== "pack") throw new UsageError("Expected: feedback pack <file>");
  expectPositionals(positionals, 2, "feedback pack <file>");
  const text = readTextFile(positionals[1]!, "input", MAX_REPORT_BYTES);
  // Inspect parsed top-level keys (decoding escapes like \u0073chema without misclassifying strings),
  // then validate capsules strictly on the raw text under the 4096-byte canonical cap.
  const parsedJson = parseJson(text, "input");
  const isCapsule =
    !!parsedJson &&
    typeof parsedJson === "object" &&
    !Array.isArray(parsedJson) &&
    ["schema", "reproHash", "findings", "exitCode"].some((k) => Object.hasOwn(parsedJson, k));
  const packed = isCapsule ? parseHedateruOfp(text) : packHedateruOfp(parsedJson);
  if (!packed.ok) throw new UsageError(`Invalid ${isCapsule ? "ofp/1 capsule" : "report"}:\n  ${packed.errors.join("\n  ")}`);
  // Emit compact JSON and keep output <= OFP_MAX_BYTES so exact 4096-byte capsules round-trip cleanly.
  if (format === "json") {
    const jsonText = JSON.stringify(packed.value);
    process.stdout.write(Buffer.byteLength(jsonText, "utf8") < OFP_MAX_BYTES ? `${jsonText}\n` : jsonText);
  } else {
    process.stdout.write(`${prettyCapsule(packed.value)}\n`);
  }
  return 0;
}

function prettyCapsule(capsule: HedateruOfp): string {
  return [
    `ofp/1 capsule  reproHash ${capsule.reproHash}`,
    `exit ${capsule.exitCode} · partial ${capsule.partial} · leaks ${capsule.summary.errorCount} · checks ${capsule.summary.checksRun}`,
    ...capsule.findings.map((f) => `  ${f.code}  ${f.layer}  ${f.method}  ${f.principal}`),
    "Holds enums, counts and a hash only: no URLs, paths, ids, tokens or response bodies.",
  ].join("\n");
}

async function doctor(args: readonly string[]): Promise<ExitCode> {
  const { positionals, flags } = parseArgs(args, ["--format"]);
  const format = formatOf(flags);
  expectPositionals(positionals, 0, "no arguments");
  const [major = 0, minor = 0] = process.versions.node.split(".").map(Number);
  const sqlite = await openMemoryDatabase().then(
    (db) => (db.close(), true),
    () => false,
  );
  const checks = [
    { name: "node>=22.5", ok: major > 22 || (major === 22 && minor >= 5), detail: process.versions.node },
    { name: "fetch", ok: typeof fetch === "function", detail: typeof fetch },
    { name: "AbortSignal.timeout", ok: typeof AbortSignal.timeout === "function", detail: typeof AbortSignal.timeout },
    { name: "node:sqlite (demo only)", ok: sqlite, detail: sqlite ? "DatabaseSync(':memory:')" : "unavailable" },
  ];
  const ok = checks.every((c) => c.ok);
  print(format, { ok, version: TOOL_VERSION, checks }, () => checks.map((c) => `${c.ok ? "✓" : "✗"} ${c.name}  ${c.detail}`).join("\n"));
  return ok ? 0 : 1;
}

export async function main(argv: readonly string[]): Promise<ExitCode> {
  const [command, ...rest] = argv;
  try {
    switch (command) {
      case "verify":
        return await verify(rest);
      case "demo":
        return await demo(rest);
      case "feedback":
        return feedback(rest);
      case "doctor":
        return await doctor(rest);
      case "mcp":
        if (rest.length) throw new UsageError("mcp takes no arguments");
        await runMcpServer();
        return 0;
      case "version":
      case "--version":
      case "-v":
        if (rest.length) throw new UsageError(`${command} takes no arguments`);
        process.stdout.write(`${TOOL_VERSION}\n`);
        return 0;
      case "--help":
      case "-h":
      case "help":
        if (rest.length) throw new UsageError(`${command} takes no arguments`);
        process.stdout.write(USAGE);
        return 0;
      default:
        throw new UsageError(command ? "Unknown command" : "Missing command");
    }
  } catch (error) {
    if (error instanceof UsageError) {
      process.stderr.write(`hedateru: ${error.message}\n\n${USAGE}`);
      return 2;
    }
    process.stderr.write(`hedateru: internal error${error instanceof Error ? ` (${error.name})` : ""}\n`);
    return 3;
  }
}

// node:sqlite (demo only) prints an ExperimentalWarning. Filter it once, here at the process entry,
// so the library never patches process globals.
process.removeAllListeners("warning");
process.on("warning", (warning) => {
  if (warning.name === "ExperimentalWarning" && /SQLite/.test(warning.message)) return;
  process.stderr.write(`${warning.name}: ${warning.message}\n`);
});
process.exitCode = await main(process.argv.slice(2));
