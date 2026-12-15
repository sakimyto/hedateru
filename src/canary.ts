// SPDX-License-Identifier: MIT
import { createHash, randomBytes } from "node:crypto";
import type { CanaryMatch, HeaderRole } from "./types.ts";

export const CANARY_PREFIX = "hdtr_canary_";

/** A fresh run seed. Pass a fixed seed to make every canary of a run reproducible. */
export function newRunSeed(): string {
  return randomBytes(9).toString("hex");
}

/** `hdtr_canary_<tenant>_<nonce>`, deterministic for (runSeed, tenant, scope). */
export function canaryToken(runSeed: string, tenant: string, scope: string): string {
  const nonce = createHash("sha256").update(`${runSeed}\0${tenant}\0${scope}`).digest("hex").slice(0, 16);
  const safeTenant = tenant.replace(/[^A-Za-z0-9]/g, "").slice(0, 24) || "t";
  return `${CANARY_PREFIX}${safeTenant}_${nonce}`;
}

export interface ObservedResponse {
  readonly body: string;
  readonly headers: Readonly<Record<string, string>>;
}

export type CanaryMatcher = (canary: string, response: ObservedResponse) => CanaryMatch | null;

/**
 * Where `canary` occurs in the response. A JSON body is decoded first, so `hdtr_canary...`
 * still matches; the raw text scan is only the fallback. The result names a location kind and
 * depth, never a key, header name or value from the response.
 */
export const findCanary: CanaryMatcher = (canary, response) => {
  for (const [name, value] of Object.entries(response.headers)) {
    if (value.includes(canary)) return { location: "header", depth: null, headerRole: headerRoleOf(name) };
  }
  let parsed: unknown;
  let isJson = true;
  try {
    parsed = JSON.parse(response.body);
  } catch {
    isJson = false;
  }
  if (isJson) {
    const hit = findInJson(parsed, canary, 0);
    if (hit) return hit;
  }
  return response.body.includes(canary) ? { location: "text", depth: null } : null;
};

export function headerRoleOf(name: string): HeaderRole {
  const n = name.toLowerCase();
  if (n === "set-cookie") return "set-cookie";
  if (n === "authorization" || n === "www-authenticate" || n.startsWith("proxy-auth")) return "auth";
  if (n === "location" || n === "content-location" || n === "refresh") return "location";
  return "other";
}

function findInJson(value: unknown, canary: string, depth: number): CanaryMatch | null {
  if (typeof value === "string") return value.includes(canary) ? { location: "json-value", depth } : null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = findInJson(item, canary, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      if (key.includes(canary)) return { location: "json-key", depth: depth + 1 };
      const hit = findInJson(child, canary, depth + 1);
      if (hit) return hit;
    }
  }
  return null;
}
