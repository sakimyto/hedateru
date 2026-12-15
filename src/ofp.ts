// SPDX-License-Identifier: MIT
// ofp/1: a zero-secret feedback capsule. Only enums, counts and a hash cross this boundary.
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import type { Parsed } from "./config.ts";
import {
  INVARIANT_OF,
  TOOL_NAME,
  TOOL_VERSION,
  VIOLATION_CODES,
  exitCodeOf,
  type ExitCode,
  type HttpMethod,
  type InvariantId,
  type ProbeLayer,
  type ProbeVariant,
  type RootCause,
  type VerifyReport,
  type ViolationCode,
} from "./types.ts";

export const OFP_SCHEMA = "ofp/1";
export const OFP_MAX_BYTES = 4096;
const MAX_FINDINGS = 64;

export interface HedateruOfpFinding {
  readonly code: ViolationCode;
  readonly invariantId: InvariantId;
  readonly layer: ProbeLayer;
  readonly principal: ProbeVariant;
  readonly method: HttpMethod;
}

export interface HedateruOfp {
  readonly schema: typeof OFP_SCHEMA;
  readonly tool: typeof TOOL_NAME;
  readonly version: typeof TOOL_VERSION;
  readonly exitCode: ExitCode;
  readonly partial: boolean;
  readonly summary: { readonly errorCount: number; readonly incompleteCount: number; readonly checksRun: number };
  readonly findings: readonly HedateruOfpFinding[];
  /** sha256 over the canonical capsule without this field. */
  readonly reproHash: string;
}

const LAYERS: readonly ProbeLayer[] = ["app-server-action", "api-route", "storage", "cache"];
const VARIANTS: readonly ProbeVariant[] = ["attacker", "attacker+spoof", "anon"];
const METHODS: readonly HttpMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/** Content no capsule may carry, checked on every key and string, with the reason reported. */
const FORBIDDEN: readonly [string, RegExp][] = [
  ["url", /[a-z][a-z0-9+.-]*:\/\/|\bwww\./i],
  ["email", /[^\s@]+@[^\s@]+\.[^\s@]+/],
  ["bearer token", /\bbearer\s+\S|\beyJ[\w-]{6,}\.[\w-]{6,}|\b(?:sk|pk|rk)_(?:live|test)_\w+|service_role/i],
  ["script", /<\s*script/i],
  ["table name", /\b(?:public|auth|storage)\.[a-z_]\w*|\b(?:from|join|into|update|table)\s+["`]?[a-z_]\w*/i],
];

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export function computeHedateruReproHash(capsule: Omit<HedateruOfp, "reproHash">): string {
  const { reproHash: _ignored, ...rest } = capsule as HedateruOfp;
  return createHash("sha256").update(canonical(rest)).digest("hex");
}

/**
 * Parse an ofp/1 capsule. Raw text is capped at OFP_MAX_BYTES before JSON.parse and must be
 * canonical (no duplicate keys, no escape sequences), so what was checked is what was sent.
 */
export function parseHedateruOfp(raw: unknown): Parsed<HedateruOfp> {
  let value = raw;
  if (typeof raw === "string") {
    if (Buffer.byteLength(raw, "utf8") > OFP_MAX_BYTES) return { ok: false, errors: [`capsule exceeds ${OFP_MAX_BYTES} bytes`] };
    try {
      value = JSON.parse(raw);
    } catch {
      return { ok: false, errors: ["capsule is not valid JSON"] };
    }
    if (JSON.stringify(value) !== stripInsignificantWhitespace(raw)) return { ok: false, errors: ["capsule is not canonical JSON (duplicate keys or escape sequences)"] };
  } else if (Buffer.byteLength(JSON.stringify(raw ?? null), "utf8") > OFP_MAX_BYTES) {
    return { ok: false, errors: [`capsule exceeds ${OFP_MAX_BYTES} bytes`] };
  }
  const errors: string[] = [];
  scan(value, errors);
  if (errors.length) return { ok: false, errors };

  const obj = value as Record<string, unknown>;
  const exact = (v: unknown, where: string, allowed: readonly string[]) => {
    if (!v || typeof v !== "object" || Array.isArray(v)) return errors.push(`${where}: expected an object`), false;
    if (Object.keys(v).some((k) => !allowed.includes(k))) errors.push(`${where}: unknown key`);
    for (const k of allowed) if (!(k in v)) errors.push(`${where}: missing "${k}"`);
    return true;
  };
  const count = (v: unknown, where: string) => {
    if (!Number.isSafeInteger(v) || (v as number) < 0) errors.push(`${where}: expected a non-negative integer`);
  };
  const oneOf = (v: unknown, where: string, allowed: readonly unknown[]) => {
    if (!allowed.includes(v)) errors.push(`${where}: not an allowed value`);
  };

  if (!exact(obj, "$", ["schema", "tool", "version", "exitCode", "partial", "summary", "findings", "reproHash"])) return { ok: false, errors };
  oneOf(obj.schema, "$.schema", [OFP_SCHEMA]);
  oneOf(obj.tool, "$.tool", [TOOL_NAME]);
  oneOf(obj.version, "$.version", [TOOL_VERSION]);
  oneOf(obj.exitCode, "$.exitCode", [0, 1, 2, 3]);
  oneOf(obj.partial, "$.partial", [true, false]);
  if (exact(obj.summary, "$.summary", ["errorCount", "incompleteCount", "checksRun"])) {
    const s = obj.summary as Record<string, unknown>;
    count(s.errorCount, "$.summary.errorCount");
    count(s.incompleteCount, "$.summary.incompleteCount");
    count(s.checksRun, "$.summary.checksRun");
  }
  if (!Array.isArray(obj.findings) || obj.findings.length > MAX_FINDINGS) errors.push(`$.findings: expected at most ${MAX_FINDINGS} entries`);
  else
    obj.findings.forEach((f, i) => {
      const where = `$.findings[${i}]`;
      if (!exact(f, where, ["code", "invariantId", "layer", "principal", "method"])) return;
      const finding = f as Record<string, unknown>;
      oneOf(finding.code, `${where}.code`, VIOLATION_CODES);
      if (finding.invariantId !== INVARIANT_OF[finding.code as ViolationCode]) errors.push(`${where}.invariantId: does not match code`);
      oneOf(finding.layer, `${where}.layer`, LAYERS);
      oneOf(finding.principal, `${where}.principal`, VARIANTS);
      oneOf(finding.method, `${where}.method`, METHODS);
    });
  if (typeof obj.reproHash !== "string" || !/^[0-9a-f]{64}$/.test(obj.reproHash)) errors.push("$.reproHash: expected 64 hex characters");
  if (errors.length) return { ok: false, errors };
  const capsule = obj as unknown as HedateruOfp;
  if (computeHedateruReproHash(capsule) !== capsule.reproHash) return { ok: false, errors: ["$.reproHash: does not match the capsule"] };
  return { ok: true, value: capsule };
}

/** JSON text without whitespace between tokens. Strings, and any escape inside them, stay byte for byte. */
function stripInsignificantWhitespace(raw: string): string {
  let out = "";
  let inString = false;
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]!;
    if (inString) {
      out += c;
      if (c === "\\") out += raw[++i] ?? "";
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
      out += c;
    } else if (c !== " " && c !== "\t" && c !== "\n" && c !== "\r") out += c;
  }
  return out;
}

/** Reports each forbidden kind of content once, by reason only: an untrusted key or value never reaches the error. */
function scan(value: unknown, errors: string[]): void {
  const reasons = new Set<string>();
  const visit = (v: unknown) => {
    if (typeof v === "string") {
      for (const [reason, pattern] of FORBIDDEN) if (pattern.test(v)) reasons.add(reason);
    } else if (Array.isArray(v)) v.forEach(visit);
    else if (v && typeof v === "object") {
      for (const [k, child] of Object.entries(v)) {
        visit(k);
        visit(child);
      }
    }
  };
  visit(value);
  for (const reason of reasons) errors.push(`capsule contains a ${reason}`);
}

const REPORT_TOP_KEYS = new Set(["tool", "version", "partial", "summary", "rootCauses", "incomplete", "delta"]);
const SUMMARY_KEYS = new Set(["errorCount", "incompleteCount", "checksRun"]);

/** Structural and internal consistency of a verify report: counts must agree with the lists they count. */
function reportErrors(report: unknown): string[] {
  if (!report || typeof report !== "object" || Array.isArray(report)) return ["input is not a hedateru verify report"];
  const r = report as Partial<VerifyReport> & Record<string, unknown>;
  if (r.tool !== TOOL_NAME || r.version !== TOOL_VERSION) return ["input is not a hedateru verify report"];
  if ("schema" in r || "protocol" in r || "reproHash" in r || "findings" in r || "exitCode" in r) {
    return ["input mixes capsule and report fields"];
  }
  if (Object.keys(r).some((k) => !REPORT_TOP_KEYS.has(k))) return ["report: unknown top-level key"];
  const s = r.summary as (VerifyReport["summary"] & Record<string, unknown>) | undefined;
  if (!s || typeof s !== "object" || Array.isArray(s) || !Array.isArray(r.rootCauses) || !Array.isArray(r.incomplete) || typeof r.partial !== "boolean") {
    return ["input is not a hedateru verify report"];
  }
  if (Object.keys(s).some((k) => !SUMMARY_KEYS.has(k))) return ["report: unknown summary key"];
  const errors: string[] = [];
  const counts = [s.errorCount, s.incompleteCount, s.checksRun];
  if (!counts.every((n) => Number.isSafeInteger(n) && (n as number) >= 0)) errors.push("report: summary counts must be non-negative integers");
  if (s.errorCount !== r.rootCauses.length) errors.push("report: summary.errorCount does not match rootCauses");
  if (s.incompleteCount !== r.incomplete.length) errors.push("report: summary.incompleteCount does not match incomplete");
  if (r.partial !== r.incomplete.length > 0) errors.push("report: partial does not match incomplete");
  if ((s.checksRun as number) < r.rootCauses.length) errors.push("report: summary.checksRun is below errorCount");
  return errors;
}

/** Pack a verify report into a capsule. Paths, ids, hints and witnesses never leave. Contradictory reports are refused. */
export function packHedateruOfp(report: unknown): Parsed<HedateruOfp> {
  const invalid = reportErrors(report);
  if (invalid.length) return { ok: false, errors: invalid };
  const r = report as VerifyReport;
  const seen = new Set<string>();
  const findings: HedateruOfpFinding[] = [];
  for (const cause of r.rootCauses as readonly Partial<RootCause>[]) {
    const finding = {
      code: cause?.code,
      invariantId: INVARIANT_OF[cause?.code as ViolationCode],
      layer: cause?.target?.layer,
      principal: cause?.witness?.principal,
      method: cause?.target?.method,
    } as HedateruOfpFinding;
    const key = canonical(finding);
    if (!seen.has(key)) seen.add(key), findings.push(finding);
  }
  findings.sort((a, b) => canonical(a).localeCompare(canonical(b)));
  const body = {
    schema: OFP_SCHEMA,
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    exitCode: exitCodeOf(r),
    partial: r.partial,
    summary: { errorCount: r.summary.errorCount, incompleteCount: r.summary.incompleteCount, checksRun: r.summary.checksRun },
    findings,
  } as const;
  const packed = { ...body, reproHash: computeHedateruReproHash(body) };
  // Ensure compact serialized JSON (with trailing newline when written by the CLI) fits OFP_MAX_BYTES.
  if (Buffer.byteLength(`${JSON.stringify(packed)}\n`, "utf8") > OFP_MAX_BYTES) {
    return { ok: false, errors: [`capsule exceeds ${OFP_MAX_BYTES} bytes`] };
  }
  return parseHedateruOfp(packed);
}
