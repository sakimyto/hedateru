// SPDX-License-Identifier: MIT
import { createHash } from "node:crypto";
import { canaryToken, findCanary, newRunSeed, type CanaryMatcher, type ObservedResponse } from "./canary.ts";
import { effectiveHeaders, isOriginRelativePath, parseHedateruConfig } from "./config.ts";
import { resolveSourceHint, type DiscoveredSource } from "./discover.ts";
import {
  FIX_HINT,
  INVARIANT_OF,
  TOOL_NAME,
  TOOL_VERSION,
  type CanaryMatch,
  type HedateruConfig,
  type HttpMethod,
  type IncompleteProbe,
  type PrincipalSpec,
  type ProbeLayer,
  type ProbeVariant,
  type RootCause,
  type SessionDelta,
  type TargetProbeSpec,
  type VerifyReport,
  type ViolationCode,
  type Witness,
} from "./types.ts";

export const DEFAULT_BUDGET_MS = 5000;

export interface EngineOptions {
  /** Swap the canary matcher, e.g. to prove a weakened matcher fails calibration. */
  readonly matcher?: CanaryMatcher;
  /** Fix the run seed so every canary of a run is reproducible. */
  readonly runSeed?: () => string;
}

export interface VerifyOptions {
  /** http(s) URL of the app. Only its origin is used, and no request ever leaves that origin. */
  readonly baseUrl: string;
  readonly config: HedateruConfig;
  /** Per-request timeout. */
  readonly budgetMs?: number;
  readonly sources?: readonly DiscoveredSource[];
}

type CheckStatus = "clean" | "violated" | "unverified";
type ProbeClass = "read" | "write" | "cache";

type Sent =
  | { readonly ok: true; readonly status: number; readonly response: ObservedResponse; readonly headerNames: readonly string[] }
  | { readonly ok: false; readonly reason: string };
type Received = Extract<Sent, { ok: true }>;

const SPOOF_HEADERS = ["x-tenant-id", "x-forwarded-user"] as const;

/** The origin of an http(s) URL with a host and no userinfo, or null. */
export function parseHttpOrigin(value: unknown): string | null {
  if (typeof value !== "string") return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if ((url.protocol !== "http:" && url.protocol !== "https:") || !url.hostname || url.username || url.password) return null;
  return url.origin;
}

/** The request URL for `path` on `origin`, or null when it would resolve anywhere else. */
export function sameOriginUrl(origin: string, path: string): URL | null {
  if (!isOriginRelativePath(path)) return null;
  let url: URL;
  try {
    url = new URL(path, origin);
  } catch {
    return null;
  }
  return url.origin === origin ? url : null;
}

export function probeClassOf(target: TargetProbeSpec): ProbeClass {
  if (target.layer === "cache") return "cache";
  return target.writePayload !== undefined && target.verifyPath !== undefined ? "write" : "read";
}

/** The codes a target's probes can confirm, so a prior finding is only "fixed" when its check ran. */
function codesOf(target: TargetProbeSpec): ViolationCode[] {
  switch (probeClassOf(target)) {
    case "cache":
      return ["CACHE_CROSS_TENANT_LEAK"];
    case "write":
      return ["CROSS_TENANT_WRITE_LEAK"];
    case "read":
      return [target.layer === "storage" ? "STORAGE_CROSS_TENANT_LEAK" : "CROSS_TENANT_READ_LEAK", "UNAUTH_READ_LEAK"];
  }
}

const stripQuery = (path: string) => path.split("?")[0]!;

/**
 * One id per check: the finding id and the key that says whether its probe ran clean. It covers
 * the origin, method, path (query stripped), layer, target id and code, so pointing a target id
 * at another endpoint or app never turns an unverified leak into "fixed".
 */
export function rootCauseId(
  code: ViolationCode,
  origin: string,
  target: { readonly id: string; readonly method: HttpMethod; readonly path: string; readonly layer: ProbeLayer },
): string {
  const shape = createHash("sha256")
    .update([origin, target.method, stripQuery(target.path), target.layer, target.id, code].join("\0"))
    .digest("hex")
    .slice(0, 8);
  return `${code}:${target.id}:${shape}`;
}

export function computeDelta(
  previous: ReadonlySet<string>,
  current: readonly string[],
  status: ReadonlyMap<string, CheckStatus>,
): { delta: SessionDelta; carried: string[] } {
  const now = new Set(current);
  const fixed: string[] = [];
  const unverified: string[] = [];
  for (const id of previous) {
    if (now.has(id)) continue;
    // A check that did not complete (or no longer runs) proves nothing: keep the finding open.
    if (status.get(id) === "clean") fixed.push(id);
    else unverified.push(id);
  }
  const remaining = [...current.filter((id) => previous.has(id)), ...unverified];
  const newlyIntroduced = current.filter((id) => !previous.has(id));
  return { delta: { fixed, remaining, newlyIntroduced }, carried: unverified };
}

/** A throttled or failing answer is no evidence that access was denied. */
const inconclusive = (status: number) => status === 429 || status >= 500;
const isAbsent = (status: number) => status === 404 || status === 410;

type WriteVerdict = { readonly kind: "clean" } | { readonly kind: "leak"; readonly match: CanaryMatch } | { readonly kind: "incomplete"; readonly reason: string };

export class HedateruOracleEngine {
  readonly #matcher: CanaryMatcher;
  readonly #runSeed: () => string;
  /** Open finding ids of this session. Null until the first run. */
  #baseline: Set<string> | null = null;

  constructor(options: EngineOptions = {}) {
    this.#matcher = options.matcher ?? findCanary;
    this.#runSeed = options.runSeed ?? newRunSeed;
  }

  get previousIds(): readonly string[] {
    return [...(this.#baseline ?? [])];
  }

  async verify(options: VerifyOptions): Promise<VerifyReport> {
    const origin = parseHttpOrigin(options.baseUrl);
    if (!origin) throw new TypeError("baseUrl: expected an http(s) URL with a host");
    // Library callers skip the CLI/MCP boundary, so every run re-checks the config it is given.
    const parsed = parseHedateruConfig(options.config);
    if (!parsed.ok) throw new TypeError(`invalid hedateru config:\n  ${parsed.errors.join("\n  ")}`);
    const config = parsed.value;
    const budgetMs = options.budgetMs ?? DEFAULT_BUDGET_MS;
    const { victim, attacker, anon } = config.principals;
    const runSeed = this.#runSeed();
    const status = new Map<string, CheckStatus>();
    const found = new Map<string, { code: ViolationCode; target: TargetProbeSpec; witness: Witness; also: ProbeVariant[] }>();
    const incomplete: IncompleteProbe[] = [];
    let checksRun = 0;

    const mark = (target: TargetProbeSpec, code: ViolationCode, next: CheckStatus) => {
      const key = rootCauseId(code, origin, target);
      const prev = status.get(key);
      if (prev === "violated" || (prev === "unverified" && next === "clean")) return;
      status.set(key, next);
    };
    const send = (principal: PrincipalSpec, method: HttpMethod, path: string, body: unknown, extra: Record<string, string> = {}) =>
      sendRequest(origin, principal, method, path, body, extra, budgetMs);
    const record = (target: TargetProbeSpec, code: ViolationCode, witness: Witness) => {
      checksRun++;
      mark(target, code, "violated");
      const id = rootCauseId(code, origin, target);
      const prior = found.get(id);
      if (prior) prior.also.push(witness.principal);
      else found.set(id, { code, target, witness, also: [] });
    };
    const clean = (target: TargetProbeSpec, code: ViolationCode) => {
      checksRun++;
      mark(target, code, "clean");
    };

    for (const target of config.targets) {
      const victimCanary = canaryToken(runSeed, victim.tenantId ?? victim.id, target.id);
      const attackerCanary = canaryToken(runSeed, attacker.tenantId ?? attacker.id, target.id);
      const fail = (variant: IncompleteProbe["variant"], reason: string, codes = codesOf(target)) => {
        incomplete.push({ targetId: target.id, variant, reason });
        for (const code of codes) mark(target, code, "unverified");
      };

      // 1. The victim plants a canary-bearing resource.
      const seedVars = { canary: victimCanary, victimTenant: victim.tenantId ?? "", resourceId: "" };
      const seeded = await send(victim, target.seed.method, fill(target.seed.path, seedVars, true), fillDeep(target.seed.body, seedVars));
      if (!seeded.ok || seeded.status < 200 || seeded.status >= 300) {
        fail("victim-seed", seeded.ok ? `seed returned HTTP ${seeded.status}` : seeded.reason);
        continue;
      }
      const resourceId = readId(seeded.response.body, target.seed.idField ?? "id");
      const needsId = JSON.stringify([target.path, target.body, target.writePayload, target.verifyPath]).includes("{resourceId}");
      if (needsId && resourceId === null) {
        fail("victim-seed", "seed response has no resource id");
        continue;
      }
      if (needsId && resourceId !== null && idCarriesCanary(resourceId, victimCanary, attackerCanary)) {
        fail("victim-seed", "seed resource id contains a canary");
        continue;
      }
      // {canary} never reaches a read request: the parser rejects it outside seed and writePayload.
      const vars = { canary: "", victimTenant: victim.tenantId ?? "", resourceId: resourceId ?? "" };
      const path = fill(target.path, vars, true);
      const body = fillDeep(target.body, vars);
      const witnessOf = (variant: ProbeVariant, sent: Received, match: CanaryMatch, spoofed?: readonly string[]): Witness => ({
        principal: variant,
        request: { method: target.method, pathTemplate: stripQuery(target.path), headerNames: sent.headerNames, ...(spoofed ? { spoofedHeaders: spoofed } : {}) },
        response: redactedResponse(sent),
        match,
      });

      // 2. Positive control: the victim must see its own canary, or the probe proves nothing.
      // A write probe's control is the readback path, always a GET: the victim never sends the write method.
      const klass = probeClassOf(target);
      const controlPath = klass === "write" ? fill(target.verifyPath!, vars, true) : path;
      const control = await send(victim, klass === "write" ? "GET" : target.method, controlPath, klass === "write" ? undefined : body);
      if (!control.ok || control.status < 200 || control.status >= 300 || !this.#matcher(victimCanary, control.response)) {
        fail("victim-control", control.ok ? `victim could not read its own canary (HTTP ${control.status})` : control.reason);
        continue;
      }

      // 3. Probes.
      if (klass === "write") {
        const code: ViolationCode = "CROSS_TENANT_WRITE_LEAK";
        const payload = fillDeep(target.writePayload, { ...vars, canary: attackerCanary });
        const attempt = await send(attacker, target.method, path, payload);
        if (!attempt.ok) {
          fail("attacker", attempt.reason, [code]);
          continue;
        }
        const readback = await send(victim, "GET", controlPath, undefined);
        if (!readback.ok) {
          fail("victim-readback", readback.reason, [code]);
          continue;
        }
        const verdict = this.#judgeWrite(target.method, attempt, readback, victimCanary, attackerCanary);
        if (verdict.kind === "incomplete") fail("victim-readback", verdict.reason, [code]);
        else if (verdict.kind === "clean") clean(target, code);
        else record(target, code, { ...witnessOf("attacker", attempt, verdict.match), readback: { pathTemplate: stripQuery(target.verifyPath!), status: readback.status } });
        continue;
      }

      const crossCode: ViolationCode =
        klass === "cache" ? "CACHE_CROSS_TENANT_LEAK" : target.layer === "storage" ? "STORAGE_CROSS_TENANT_LEAK" : "CROSS_TENANT_READ_LEAK";
      const attempts: { variant: ProbeVariant; principal: PrincipalSpec; code: ViolationCode; extra?: Record<string, string> }[] =
        klass === "cache"
          ? [
              { variant: "attacker", principal: attacker, code: crossCode },
              { variant: "anon", principal: anon, code: crossCode },
            ]
          : [
              { variant: "attacker", principal: attacker, code: crossCode },
              { variant: "attacker+spoof", principal: attacker, code: crossCode, extra: { "x-tenant-id": victim.tenantId ?? "", "x-forwarded-user": victim.id } },
              { variant: "anon", principal: anon, code: "UNAUTH_READ_LEAK" },
            ];
      for (const a of attempts) {
        const sent = await send(a.principal, target.method, path, body, a.extra);
        if (!sent.ok) {
          fail(a.variant, sent.reason, [a.code]);
          continue;
        }
        const match = this.#matcher(victimCanary, sent.response);
        if (match) record(target, a.code, witnessOf(a.variant, sent, match, a.extra ? SPOOF_HEADERS : undefined));
        else if (inconclusive(sent.status)) fail(a.variant, `HTTP ${sent.status}`, [a.code]);
        else clean(target, a.code);
      }
    }

    const rootCauses: RootCause[] = [...found].map(([id, f]) => ({
      id,
      code: f.code,
      invariantId: INVARIANT_OF[f.code],
      target: { id: f.target.id, method: f.target.method, path: stripQuery(f.target.path), layer: f.target.layer },
      sourceHint: f.target.sourceHint ?? (options.sources ? resolveSourceHint(options.sources, f.target) : null),
      witness: f.witness,
      ...(f.also.length ? { alsoReproducedBy: f.also } : {}),
      fixHint: FIX_HINT[f.code],
    }));

    const currentIds = rootCauses.map((r) => r.id);
    let delta: SessionDelta | undefined;
    const next = new Set(currentIds);
    if (this.#baseline) {
      const computed = computeDelta(this.#baseline, currentIds, status);
      delta = computed.delta;
      for (const id of computed.carried) next.add(id);
    }
    this.#baseline = next;

    return {
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      partial: incomplete.length > 0,
      summary: { errorCount: rootCauses.length, incompleteCount: incomplete.length, checksRun },
      rootCauses,
      incomplete,
      ...(delta ? { delta } : {}),
    };
  }

  /**
   * A write leak needs positive evidence on the victim's readback: the attacker's canary
   * (POST/PUT/PATCH) or an explicit 404/410 (DELETE). A readback that shows neither the victim's
   * nor the attacker's state, or a throttled/failed attacker request, proves nothing.
   */
  #judgeWrite(method: HttpMethod, attempt: Received, readback: Received, victimCanary: string, attackerCanary: string): WriteVerdict {
    const victimSeen = readback.status >= 200 && readback.status < 300 && this.#matcher(victimCanary, readback.response) !== null;
    const attackerFailed = inconclusive(attempt.status);
    if (method === "DELETE") {
      if (isAbsent(readback.status)) {
        if (this.#matcher(victimCanary, readback.response) !== null) {
          return { kind: "incomplete", reason: `victim readback returned HTTP ${readback.status} while still carrying the victim canary` };
        }
        return { kind: "leak", match: { location: "absent", depth: null } };
      }
      if (victimSeen) return attackerFailed ? { kind: "incomplete", reason: `attacker request returned HTTP ${attempt.status}` } : { kind: "clean" };
      return { kind: "incomplete", reason: `victim readback returned HTTP ${readback.status} without the victim canary or an explicit 404/410` };
    }
    if (readback.status < 200 || readback.status >= 300) return { kind: "incomplete", reason: `victim readback returned HTTP ${readback.status}` };
    const written = this.#matcher(attackerCanary, readback.response);
    if (written) return { kind: "leak", match: written };
    if (!victimSeen) return { kind: "incomplete", reason: "victim readback shows neither the victim nor the attacker canary" };
    return attackerFailed ? { kind: "incomplete", reason: `attacker request returned HTTP ${attempt.status}` } : { kind: "clean" };
  }
}

const ALLOWED_MEDIA_TYPES = new Set([
  "application/json",
  "application/problem+json",
  "application/ld+json",
  "application/xml",
  "application/octet-stream",
  "text/plain",
  "text/html",
  "text/csv",
  "text/xml",
]);

function redactedResponse(sent: Received): Witness["response"] {
  const h = sent.response.headers;
  const rawType = (h["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
  let mediaType: string | null = null;
  if (rawType.length > 0) {
    if (ALLOWED_MEDIA_TYPES.has(rawType)) mediaType = rawType;
    else if (/^[a-z0-9!#$&^_.+-]{1,64}\/[a-z0-9!#$&^_.+-]{1,64}$/.test(rawType)) mediaType = "other";
  }
  const cacheControl = (h["cache-control"] ?? "").toLowerCase();
  const vary = (h["vary"] ?? "").toLowerCase().split(",").map((v) => v.trim());
  return {
    status: sent.status,
    mediaType,
    sharedCacheable: /\b(?:public|s-maxage)\b/.test(cacheControl) && !/\b(?:private|no-store)\b/.test(cacheControl),
    varyIncludesCookieOrAuth: vary.some((v) => v === "cookie" || v === "authorization" || v === "*"),
  };
}

async function sendRequest(
  origin: string,
  principal: PrincipalSpec,
  method: HttpMethod,
  path: string,
  body: unknown,
  extra: Record<string, string>,
  budgetMs: number,
): Promise<Sent> {
  // Credentials go to the target origin only: checked right before the request, never followed through a redirect.
  const url = sameOriginUrl(origin, path);
  if (!url) return { ok: false, reason: "refused: request would leave the target origin" };
  const headers: Record<string, string> = { ...effectiveHeaders(principal), ...extra };
  if (body !== undefined) headers["content-type"] = "application/json";
  try {
    const response = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "manual",
      signal: AbortSignal.timeout(budgetMs),
    });
    const text = await response.text();
    const observed: Record<string, string> = {};
    response.headers.forEach((value, name) => {
      observed[name.toLowerCase()] = value;
    });
    return { ok: true, status: response.status, response: { body: text, headers: observed }, headerNames: Object.keys(headers).sort() };
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    return { ok: false, reason: name === "TimeoutError" || name === "AbortError" ? `timeout after ${budgetMs}ms` : "network error" };
  }
}

interface TemplateVars {
  readonly canary: string;
  readonly victimTenant: string;
  readonly resourceId: string;
}

function fill(template: string, vars: TemplateVars, inPath = false): string {
  const enc = (v: string) => (inPath ? encodeURIComponent(v) : v);
  return template
    .replaceAll("{canary}", enc(vars.canary))
    .replaceAll("{victimTenant}", enc(vars.victimTenant))
    .replaceAll("{resourceId}", enc(vars.resourceId));
}

function fillDeep(value: unknown, vars: TemplateVars): unknown {
  if (typeof value === "string") return fill(value, vars);
  if (Array.isArray(value)) return value.map((v) => fillDeep(v, vars));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, fillDeep(v, vars)]));
  return value;
}

function idCarriesCanary(resourceId: string, victimCanary: string, attackerCanary: string): boolean {
  let decoded = resourceId;
  try {
    decoded = decodeURIComponent(resourceId);
  } catch {
    // keep raw string if percent-encoding is malformed
  }
  return (
    resourceId.includes(victimCanary) ||
    resourceId.includes(attackerCanary) ||
    decoded.includes(victimCanary) ||
    decoded.includes(attackerCanary)
  );
}

function readId(body: string, field: string): string | null {
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    const id = parsed?.[field];
    return typeof id === "string" || typeof id === "number" ? String(id) : null;
  } catch {
    return null;
  }
}
