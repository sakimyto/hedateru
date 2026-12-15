// SPDX-License-Identifier: MIT
// Boundary parser for user-supplied probe configs. Everything past it trusts HedateruConfig.
import type { HedateruConfig, HttpMethod, PrincipalSpec, ProbeLayer, SeedSpec, TargetProbeSpec } from "./types.ts";

export type Parsed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly errors: readonly string[] };

const METHODS: readonly HttpMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const LAYERS: readonly ProbeLayer[] = ["app-server-action", "api-route", "storage", "cache"];
const TARGET_ID = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_TARGETS = 64;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

export function parseHedateruConfig(raw: unknown): Parsed<HedateruConfig> {
  const errors: string[] = [];
  const err = (msg: string) => {
    errors.push(msg);
    return undefined;
  };
  const keys = (v: Obj, where: string, allowed: readonly string[]) => {
    for (const k of Object.keys(v)) if (!allowed.includes(k)) err(`${where}: unknown key "${k}"`);
  };
  const str = (v: unknown, where: string) => (typeof v === "string" && v.length > 0 ? v : err(`${where}: expected a non-empty string`));
  const path = (v: unknown, where: string) => {
    const s = str(v, where);
    return s !== undefined && !s.startsWith("/") ? err(`${where}: must start with "/"`) : s;
  };
  const record = (v: unknown, where: string): Record<string, string> => {
    if (v === undefined) return {};
    if (!isObj(v) || Object.values(v).some((x) => typeof x !== "string")) {
      err(`${where}: expected an object of strings`);
      return {};
    }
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
    const headers = record(v.headers, `${where}.headers`);
    const cookies = record(v.cookies, `${where}.cookies`);
    if (role !== "anon" && !Object.keys(headers).length && !Object.keys(cookies).length) err(`${where}: needs headers or cookies that authenticate it`);
    return id === undefined || tenantId === undefined ? undefined : { id, role, tenantId, headers, cookies };
  };

  const seed = (v: unknown, where: string): SeedSpec | undefined => {
    if (!isObj(v)) return err(`${where}: expected an object`);
    keys(v, where, ["method", "path", "body", "idField"]);
    const method = v.method ?? "POST";
    if (method !== "POST" && method !== "PUT") err(`${where}.method: must be POST or PUT`);
    const p = path(v.path, `${where}.path`);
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
    const p = path(v.path, `${where}.path`);
    const s = seed(v.seed, `${where}.seed`);
    const verifyPath = v.verifyPath === undefined ? undefined : path(v.verifyPath, `${where}.verifyPath`);
    if ((v.writePayload === undefined) !== (v.verifyPath === undefined)) err(`${where}: writePayload and verifyPath go together`);
    if (v.writePayload !== undefined && method === "GET") err(`${where}: a write probe cannot use GET`);
    if (v.writePayload !== undefined && layer === "cache") err(`${where}: a cache probe cannot write`);
    const sourceHint = v.sourceHint === undefined ? undefined : str(v.sourceHint, `${where}.sourceHint`);
    if (id === undefined || method === undefined || layer === undefined || p === undefined || s === undefined) return undefined;
    return {
      id,
      method,
      path: p,
      layer,
      seed: s,
      ...(v.body !== undefined ? { body: v.body } : {}),
      ...(v.writePayload !== undefined ? { writePayload: v.writePayload } : {}),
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
  const rawTargets = Array.isArray(raw.targets) ? raw.targets : (err("targets: expected an array"), []);
  if (rawTargets.length === 0 || rawTargets.length > MAX_TARGETS) err(`targets: expected 1 to ${MAX_TARGETS} entries`);
  const targets = rawTargets.map(target);
  const ids = targets.filter((t): t is TargetProbeSpec => !!t).map((t) => t.id);
  if (new Set(ids).size !== ids.length) err("targets: ids must be unique");
  if (errors.length || !victim || !attacker || !anon) return { ok: false, errors };
  return { ok: true, value: { principals: { victim, attacker, anon }, targets: targets as TargetProbeSpec[] } };
}
