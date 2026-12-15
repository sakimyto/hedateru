// SPDX-License-Identifier: MIT
import { createHash } from "node:crypto";
import { canaryToken, findCanary, newRunSeed, type CanaryMatcher, type ObservedResponse } from "./canary.ts";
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

const SPOOF_HEADERS = ["x-tenant-id", "x-forwarded-user"] as const;

export function probeClassOf(target: TargetProbeSpec): ProbeClass {
  if (target.layer === "cache") return "cache";
  return target.verifyPath !== undefined && target.writePayload !== undefined ? "write" : "read";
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

export function rootCauseId(code: ViolationCode, target: Pick<TargetProbeSpec, "id" | "method" | "path">): string {
  const shape = createHash("sha256").update(`${target.method} ${target.path}`).digest("hex").slice(0, 8);
  return `${code}:${target.id}:${shape}`;
}

export function computeDelta(
  previous: ReadonlyMap<string, string>,
  current: readonly string[],
  status: ReadonlyMap<string, CheckStatus>,
): { delta: SessionDelta; carried: Map<string, string> } {
  const now = new Set(current);
  const fixed: string[] = [];
  const unverified: string[] = [];
  for (const [id, checkKey] of previous) {
    if (now.has(id)) continue;
    // A check that did not complete (or no longer runs) proves nothing: keep the finding open.
    if (status.get(checkKey) === "clean") fixed.push(id);
    else unverified.push(id);
  }
  const remaining = [...current.filter((id) => previous.has(id)), ...unverified];
  const newlyIntroduced = current.filter((id) => !previous.has(id));
  const carried = new Map<string, string>();
  for (const id of unverified) carried.set(id, previous.get(id)!);
  return { delta: { fixed, remaining, newlyIntroduced }, carried };
}

const checkKeyOf = (targetId: string, code: ViolationCode) => `${targetId}\u0000${code}`;

export class HedateruOracleEngine {
  readonly #matcher: CanaryMatcher;
  readonly #runSeed: () => string;
  /** Open findings of this session: root cause id -> check key. Null until the first run. */
  #baseline: Map<string, string> | null = null;

  constructor(options: EngineOptions = {}) {
    this.#matcher = options.matcher ?? findCanary;
    this.#runSeed = options.runSeed ?? newRunSeed;
  }

  get previousIds(): readonly string[] {
    return [...(this.#baseline?.keys() ?? [])];
  }

  async verify(options: VerifyOptions): Promise<VerifyReport> {
    const budgetMs = options.budgetMs ?? DEFAULT_BUDGET_MS;
    const { victim, attacker, anon } = options.config.principals;
    const runSeed = this.#runSeed();
    const status = new Map<string, CheckStatus>();
    const found = new Map<string, { code: ViolationCode; target: TargetProbeSpec; witness: Witness; also: ProbeVariant[] }>();
    const incomplete: IncompleteProbe[] = [];
    let checksRun = 0;

    const mark = (target: TargetProbeSpec, code: ViolationCode, next: CheckStatus) => {
      const key = checkKeyOf(target.id, code);
      const prev = status.get(key);
      if (prev === "violated" || (prev === "unverified" && next === "clean")) return;
      status.set(key, next);
    };
    const send = (principal: PrincipalSpec, method: HttpMethod, path: string, body: unknown, extra: Record<string, string> = {}) =>
      sendRequest(options.baseUrl, principal, method, path, body, extra, budgetMs);
    const record = (target: TargetProbeSpec, code: ViolationCode, witness: Witness) => {
      mark(target, code, "violated");
      const id = rootCauseId(code, target);
      const prior = found.get(id);
      if (prior) prior.also.push(witness.principal);
      else found.set(id, { code, target, witness, also: [] });
    };

    for (const target of options.config.targets) {
      const victimCanary = canaryToken(runSeed, victim.tenantId ?? victim.id, target.id);
      const attackerCanary = canaryToken(runSeed, attacker.tenantId ?? attacker.id, target.id);
      const fail = (variant: IncompleteProbe["variant"], reason: string, codes = codesOf(target)) => {
        incomplete.push({ targetId: target.id, variant, reason });
        for (const code of codes) mark(target, code, "unverified");
      };

      // 1. The victim plants a canary-bearing resource.
      const seedVars = { canary: victimCanary, victimTenant: victim.tenantId ?? "", resourceId: "" };
      const seeded = await send(victim, target.seed.method, fill(target.seed.path, seedVars, true), fillDeep(target.seed.body, seedVars));
      if (!seeded.ok || seeded.status >= 300) {
        fail("victim-seed", seeded.ok ? `seed returned HTTP ${seeded.status}` : seeded.reason);
        continue;
      }
      const resourceId = readId(seeded.response.body, target.seed.idField ?? "id");
      const needsId = JSON.stringify([target.path, target.body, target.writePayload, target.verifyPath]).includes("{resourceId}");
      if (needsId && resourceId === null) {
        fail("victim-seed", `seed response has no "${target.seed.idField ?? "id"}"`);
        continue;
      }
      const vars = { canary: victimCanary, victimTenant: victim.tenantId ?? "", resourceId: resourceId ?? "" };
      const path = fill(target.path, vars, true);
      const body = fillDeep(target.body, vars);
      const witnessOf = (variant: ProbeVariant, sent: Extract<Sent, { ok: true }>, match: CanaryMatch, spoofed?: readonly string[]): Witness => ({
        principal: variant,
        request: { method: target.method, pathTemplate: target.path, headerNames: sent.headerNames, ...(spoofed ? { spoofedHeaders: spoofed } : {}) },
        response: {
          status: sent.status,
          contentType: sent.response.headers["content-type"] ?? null,
          cacheControl: sent.response.headers["cache-control"] ?? null,
          vary: sent.response.headers["vary"] ?? null,
        },
        match,
      });

      // 2. Positive control: the victim must see its own canary, or the probe proves nothing.
      const klass = probeClassOf(target);
      const controlPath = klass === "write" ? fill(target.verifyPath!, vars, true) : path;
      const control = await send(victim, klass === "write" ? "GET" : target.method, controlPath, klass === "write" ? undefined : body);
      if (!control.ok || !this.#matcher(victimCanary, control.response)) {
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
        // Only a readable answer is evidence: 2xx, or 404/410 after a DELETE. Anything else proves nothing.
        const usable = readback.ok && (readback.status < 300 || (target.method === "DELETE" && (readback.status === 404 || readback.status === 410)));
        if (!readback.ok || !usable) {
          fail("victim-readback", readback.ok ? `victim readback returned HTTP ${readback.status}` : readback.reason, [code]);
          continue;
        }
        checksRun++;
        // PATCH/PUT/POST plant the attacker canary. DELETE shows up as the victim's canary vanishing.
        const match: CanaryMatch | null =
          target.method === "DELETE"
            ? this.#matcher(victimCanary, readback.response)
              ? null
              : { canary: victimCanary, location: "text", key: "victim-readback-missing", offset: -1 }
            : this.#matcher(attackerCanary, readback.response);
        if (match) record(target, code, { ...witnessOf("attacker", attempt, match), readback: { pathTemplate: target.verifyPath!, status: readback.status } });
        else mark(target, code, "clean");
        continue;
      }

      const crossCode: ViolationCode =
        klass === "cache" ? "CACHE_CROSS_TENANT_LEAK" : target.layer === "storage" ? "STORAGE_CROSS_TENANT_LEAK" : "CROSS_TENANT_READ_LEAK";
      const attempts: { variant: ProbeVariant; principal: PrincipalSpec; code: ViolationCode; extra?: Record<string, string> }[] = [
        { variant: "attacker", principal: attacker, code: crossCode },
      ];
      if (klass === "read") {
        attempts.push(
          { variant: "attacker+spoof", principal: attacker, code: crossCode, extra: { "x-tenant-id": victim.tenantId ?? "", "x-forwarded-user": victim.id } },
          { variant: "anon", principal: anon, code: "UNAUTH_READ_LEAK" },
        );
      }
      for (const a of attempts) {
        const sent = await send(a.principal, target.method, path, body, a.extra);
        if (!sent.ok) {
          fail(a.variant, sent.reason, [a.code]);
          continue;
        }
        checksRun++;
        const match = this.#matcher(victimCanary, sent.response);
        if (match) record(target, a.code, witnessOf(a.variant, sent, match, a.extra ? SPOOF_HEADERS : undefined));
        else mark(target, a.code, "clean");
      }
    }

    const rootCauses: RootCause[] = [...found].map(([id, f]) => ({
      id,
      code: f.code,
      invariantId: INVARIANT_OF[f.code],
      target: { id: f.target.id, method: f.target.method, path: f.target.path, layer: f.target.layer },
      sourceHint: f.target.sourceHint ?? (options.sources ? resolveSourceHint(options.sources, f.target) : null),
      witness: f.witness,
      ...(f.also.length ? { alsoReproducedBy: f.also } : {}),
      fixHint: FIX_HINT[f.code],
    }));

    const currentIds = rootCauses.map((r) => r.id);
    let delta: SessionDelta | undefined;
    const next = new Map(rootCauses.map((r) => [r.id, checkKeyOf(r.target.id, r.code)] as const));
    if (this.#baseline) {
      const computed = computeDelta(this.#baseline, currentIds, status);
      delta = computed.delta;
      for (const [id, key] of computed.carried) next.set(id, key);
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
}

async function sendRequest(
  baseUrl: string,
  principal: PrincipalSpec,
  method: HttpMethod,
  path: string,
  body: unknown,
  extra: Record<string, string>,
  budgetMs: number,
): Promise<Sent> {
  const headers: Record<string, string> = { ...principal.headers, ...extra };
  const cookie = Object.entries(principal.cookies)
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
  if (cookie) headers.cookie = cookie;
  if (body !== undefined) headers["content-type"] = "application/json";
  let url: URL;
  try {
    url = new URL(path, baseUrl);
  } catch {
    return { ok: false, reason: "invalid url" };
  }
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
    return { ok: true, status: response.status, response: { body: text, headers: observed }, headerNames: Object.keys(headers).map((h) => h.toLowerCase()).sort() };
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

function readId(body: string, field: string): string | null {
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    const id = parsed?.[field];
    return typeof id === "string" || typeof id === "number" ? String(id) : null;
  } catch {
    return null;
  }
}
