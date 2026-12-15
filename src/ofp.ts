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

export function parseHedateruOfp(raw: unknown): Parsed<HedateruOfp> {
  let value = raw;
  const text = typeof raw === "string" ? raw : JSON.stringify(raw ?? null);
  if (Buffer.byteLength(text, "utf8") > OFP_MAX_BYTES) return { ok: false, errors: [`capsule exceeds ${OFP_MAX_BYTES} bytes`] };
  if (typeof raw === "string") {
    try {
      value = JSON.parse(raw);
    } catch {
      return { ok: false, errors: ["capsule is not valid JSON"] };
    }
  }
  const errors: string[] = [];
  scan(value, "$", errors);
  if (errors.length) return { ok: false, errors };

  const obj = value as Record<string, unknown>;
  const exact = (v: unknown, where: string, allowed: readonly string[]) => {
    if (!v || typeof v !== "object" || Array.isArray(v)) return errors.push(`${where}: expected an object`), false;
    for (const k of Object.keys(v)) if (!allowed.includes(k)) errors.push(`${where}: unknown key "${k}"`);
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

function scan(value: unknown, where: string, errors: string[]): void {
  const check = (s: string, at: string) => {
    for (const [reason, pattern] of FORBIDDEN) if (pattern.test(s)) errors.push(`${at}: contains a ${reason}`);
  };
  if (typeof value === "string") return check(value, where);
  if (Array.isArray(value)) return value.forEach((v, i) => scan(v, `${where}[${i}]`, errors));
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      check(k, `${where} key`);
      scan(v, `${where}.${k}`, errors);
    }
  }
}

/** Pack a verify report into a capsule. Paths, ids, hints and witnesses never leave. */
export function packHedateruOfp(report: unknown): Parsed<HedateruOfp> {
  const r = report as VerifyReport;
  if (!r || typeof r !== "object" || r.tool !== TOOL_NAME || !r.summary || !Array.isArray(r.rootCauses)) {
    return { ok: false, errors: ["input is not a hedateru verify report"] };
  }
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
    partial: r.partial === true,
    summary: { errorCount: r.summary.errorCount, incompleteCount: r.summary.incompleteCount, checksRun: r.summary.checksRun },
    findings,
  } as const;
  return parseHedateruOfp({ ...body, reproHash: computeHedateruReproHash(body) });
}
