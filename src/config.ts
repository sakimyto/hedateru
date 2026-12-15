// SPDX-License-Identifier: MIT
// Boundary parser for user-supplied probe configs. Everything past it trusts HedateruConfig.
// Error messages name structural locations only: never an unknown key, a value or a URL from the input.
import type { HedateruConfig, HttpMethod, PrincipalSpec, ProbeLayer, SeedSpec, TargetProbeSpec } from "./types.ts";

export type Parsed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly errors: readonly string[] };

const METHODS: readonly HttpMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const LAYERS: readonly ProbeLayer[] = ["app-server-action", "api-route", "storage", "cache"];
const TARGET_ID = /^[A-Za-z0-9._-]{1,64}$/;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const CONTROL_CHAR = /[\u0000-\u001f\u007f]/;
const MAX_TARGETS = 64;
const CANARY = "{canary}";
/** Only recognized authentication/session headers count as credentials; unrelated request headers never distinguish principals. */
const AUTH_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "apikey",
  "api-key",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-id-token",
  "x-session-id",
  "x-session-token",
  "x-supabase-auth",
]);
const PER_USER_SESSION_HEADERS = new Set(["cookie", "authorization", "proxy-authorization"]);
const ANON_SAFE_HEADERS = new Set(["accept", "accept-language", "content-type"]);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const mentionsCanary = (v: unknown) => v !== undefined && JSON.stringify(v).includes(CANARY);
/** {canary} inside a string value: the only place a template is filled. Keys are sent as written. */
const fillsCanary = (v: unknown): boolean =>
  typeof v === "string" ? v.includes(CANARY) : Array.isArray(v) ? v.some(fillsCanary) : !!v && typeof v === "object" && Object.values(v).some(fillsCanary);

/**
 * A request path that can only resolve on the base origin: starts with one "/", and holds no
 * backslash or control character (WHATWG URL parsing turns "\" into "/", so "/\evil" is "//evil").
 */
export function isOriginRelativePath(path: string): boolean {
  return path.startsWith("/") && !path.startsWith("//") && !path.includes("\\") && !CONTROL_CHAR.test(path);
}

/** The credential headers a principal sends: names lowercased, `cookies` folded into one `cookie` header. */
export function effectiveHeaders(p: Pick<PrincipalSpec, "headers" | "cookies">): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(p.headers)) {
    const name = k.toLowerCase();
    headers[name] = headers[name] === undefined ? v : `${headers[name]}${name === "cookie" ? "; " : ", "}${v}`;
  }
  const cookies = Object.entries(p.cookies).map(([k, v]) => `${k}=${v}`);
  if (cookies.length) headers.cookie = [headers.cookie, ...cookies].filter(Boolean).join("; ");
  return headers;
}

/** Only allowlisted auth headers/cookies count toward identity, with cookie pairs normalized and deduplicated. */
function credentialEntries(p: Pick<PrincipalSpec, "headers" | "cookies">): [string, string][] {
  const entries: [string, string][] = [];
  for (const [k, v] of Object.entries(effectiveHeaders(p))) {
    if (!AUTH_HEADER_NAMES.has(k)) continue;
    const normalized =
      k === "cookie"
        ? [...new Set(v.split(";").map((c) => c.trim()).filter(Boolean))].sort().join("; ")
        : v.trim();
    if (normalized.length > 0) entries.push([k, normalized]);
  }
  return entries.sort((a, b) => (a[0]! < b[0]! ? -1 : 1));
}

function credentialKey(p: Pick<PrincipalSpec, "headers" | "cookies">): string {
  return JSON.stringify(credentialEntries(p));
}

function sharesSessionCredential(a: PrincipalSpec, b: PrincipalSpec): boolean {
  const mapA = new Map(credentialEntries(a));
  for (const [k, v] of credentialEntries(b)) {
    if (PER_USER_SESSION_HEADERS.has(k) && mapA.get(k) === v) return true;
  }
  return false;
}

export function parseHedateruConfig(raw: unknown): Parsed<HedateruConfig> {
  const errors: string[] = [];
  const err = (msg: string) => {
    errors.push(msg);
    return undefined;
  };
  const keys = (v: Obj, where: string, allowed: readonly string[]) => {
    const unknown = Object.keys(v).filter((k) => !allowed.includes(k)).length;
    if (unknown) err(`${where}: ${unknown} unknown key${unknown > 1 ? "s" : ""}`);
  };
  const str = (v: unknown, where: string) => (typeof v === "string" && v.length > 0 ? v : err(`${where}: expected a non-empty string`));
  const path = (v: unknown, where: string, canaryAllowed: boolean) => {
    const s = str(v, where);
    if (s === undefined) return undefined;
    if (!isOriginRelativePath(s)) return err(`${where}: must be an origin-relative path (one leading "/", no "\\" or control characters)`);
    if (!canaryAllowed && s.includes(CANARY)) return err(`${where}: {canary} is only allowed in seed.path, seed.body and writePayload`);
    return s;
  };
  const record = (v: unknown, where: string, name: RegExp): Record<string, string> => {
    if (v === undefined) return {};
    if (!isObj(v) || Object.values(v).some((x) => typeof x !== "string")) {
      err(`${where}: expected an object of strings`);
      return {};
    }
    const entries = Object.entries(v as Record<string, string>);
    if (entries.some(([k, x]) => !name.test(k) || CONTROL_CHAR.test(x) || (where.endsWith("cookies") && x.includes(";")))) err(`${where}: invalid name or value`);
    if (entries.some(([k, x]) => k.includes(CANARY) || x.includes(CANARY))) err(`${where}: {canary} is not allowed in credentials`);
    return v as Record<string, string>;
  };

  const principal = (v: unknown, role: PrincipalSpec["role"]): PrincipalSpec | undefined => {
    const where = `principals.${role}`;
    if (v === undefined && role === "anon") return { id: "anon", role, tenantId: null, headers: {}, cookies: {} };
    if (!isObj(v)) return err(`${where}: expected an object`);
    keys(v, where, ["id", "role", "tenantId", "headers", "cookies"]);
    if (v.role !== undefined && v.role !== role) err(`${where}.role: must be "${role}"`);
    const id = role === "anon" && v.id === undefined ? "anon" : str(v.id, `${where}.id`);
    const tenantId = role === "anon" ? (v.tenantId === undefined || v.tenantId === null ? null : err(`${where}.tenantId: must be null`)) : str(v.tenantId, `${where}.tenantId`);
    const headers = record(v.headers, `${where}.headers`, HEADER_NAME);
    const cookies = record(v.cookies, `${where}.cookies`, HEADER_NAME);
    const credCount = credentialEntries({ headers, cookies }).length;
    if (role === "anon" && (Object.keys(cookies).length > 0 || Object.keys(headers).some((k) => !ANON_SAFE_HEADERS.has(k.toLowerCase())))) {
      err(`${where}: anonymous principal cannot send cookies or credential headers`);
    }
    if (role !== "anon" && credCount === 0) err(`${where}: needs headers or cookies that authenticate it`);
    return id === undefined || tenantId === undefined ? undefined : { id, role, tenantId, headers, cookies };
  };

  const seed = (v: unknown, where: string): SeedSpec | undefined => {
    if (!isObj(v)) return err(`${where}: expected an object`);
    keys(v, where, ["method", "path", "body", "idField"]);
    const method = v.method ?? "POST";
    if (method !== "POST" && method !== "PUT") err(`${where}.method: must be POST or PUT`);
    const p = path(v.path, `${where}.path`, true);
    const idField = v.idField === undefined ? undefined : str(v.idField, `${where}.idField`);
    if (p === undefined) return undefined;
    return { method: method as SeedSpec["method"], path: p, ...(v.body !== undefined ? { body: v.body } : {}), ...(idField ? { idField } : {}) };
  };

  const target = (v: unknown, i: number): TargetProbeSpec | undefined => {
    const where = `targets[${i}]`;
    if (!isObj(v)) return err(`${where}: expected an object`);
    keys(v, where, ["id", "method", "path", "layer", "seed", "body", "writePayload", "verifyPath", "sourceHint"]);
    const id = typeof v.id === "string" && TARGET_ID.test(v.id) ? v.id : err(`${where}.id: must match ${TARGET_ID}`);
    const method = METHODS.includes(v.method as HttpMethod) ? (v.method as HttpMethod) : err(`${where}.method: one of ${METHODS.join(", ")}`);
    const layer = LAYERS.includes(v.layer as ProbeLayer) ? (v.layer as ProbeLayer) : err(`${where}.layer: one of ${LAYERS.join(", ")}`);
    const p = path(v.path, `${where}.path`, false);
    const s = seed(v.seed, `${where}.seed`);
    const verifyPath = v.verifyPath === undefined ? undefined : path(v.verifyPath, `${where}.verifyPath`, false);
    const write = v.writePayload !== undefined;
    if (write !== (v.verifyPath !== undefined)) err(`${where}: writePayload and verifyPath go together`);
    if (mentionsCanary(v.body)) err(`${where}.body: {canary} is only allowed in seed.path, seed.body and writePayload`);
    if (write && method === "GET") err(`${where}: a write probe cannot use GET`);
    if (write && layer === "cache") err(`${where}: a cache probe cannot write`);
    // DELETE is never a read: the victim's control request would delete its own resource.
    if (method === "DELETE" && !write) err(`${where}: a DELETE probe needs writePayload and verifyPath`);
    // Without the attacker canary a readback can never tell a write leak from a no-op.
    if (write && method !== "DELETE" && !fillsCanary(v.writePayload)) err(`${where}.writePayload: must contain {canary} in a string value`);
    const sourceHint = v.sourceHint === undefined ? undefined : str(v.sourceHint, `${where}.sourceHint`);
    if (id === undefined || method === undefined || layer === undefined || p === undefined || s === undefined) return undefined;
    return {
      id,
      method,
      path: p,
      layer,
      seed: s,
      ...(v.body !== undefined ? { body: v.body } : {}),
      ...(write ? { writePayload: v.writePayload } : {}),
      ...(verifyPath !== undefined ? { verifyPath } : {}),
      ...(sourceHint !== undefined ? { sourceHint } : {}),
    };
  };

  if (!isObj(raw)) return { ok: false, errors: ["config: expected a JSON object"] };
  keys(raw, "config", ["principals", "targets"]);
  const principals = isObj(raw.principals) ? raw.principals : (err("principals: expected an object"), {});
  keys(principals, "principals", ["victim", "attacker", "anon"]);
  const victim = principal(principals.victim, "victim");
  const attacker = principal(principals.attacker, "attacker");
  const anon = principal(principals.anon, "anon");
  if (victim && attacker && victim.tenantId === attacker.tenantId) err("principals: victim and attacker must be in different tenants");
  if (victim && attacker && (credentialKey(victim) === credentialKey(attacker) || sharesSessionCredential(victim, attacker))) {
    err("principals: victim and attacker must use different credentials");
  }
  const rawTargets = Array.isArray(raw.targets) ? raw.targets : (err("targets: expected an array"), []);
  if (rawTargets.length === 0 || rawTargets.length > MAX_TARGETS) err(`targets: expected 1 to ${MAX_TARGETS} entries`);
  const targets = rawTargets.map(target);
  const ids = targets.filter((t): t is TargetProbeSpec => !!t).map((t) => t.id);
  if (new Set(ids).size !== ids.length) err("targets: ids must be unique");
  if (errors.length || !victim || !attacker || !anon) return { ok: false, errors };
  return { ok: true, value: { principals: { victim, attacker, anon }, targets: targets as TargetProbeSpec[] } };
}
