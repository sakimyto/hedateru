// SPDX-License-Identifier: MIT
import { createHash, randomBytes } from "node:crypto";
import type { CanaryMatch } from "./types.ts";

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

/** Where `canary` occurs in the response: deepest JSON key, raw body offset, or header name. */
export const findCanary: CanaryMatcher = (canary, response) => {
  for (const [name, value] of Object.entries(response.headers)) {
    const offset = value.indexOf(canary);
    if (offset >= 0) return { canary, location: "header", key: name.toLowerCase(), offset };
  }
  const bodyOffset = response.body.indexOf(canary);
  if (bodyOffset < 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(response.body);
  } catch {
    return { canary, location: "text", key: "body", offset: bodyOffset };
  }
  const hit = findInJson(parsed, canary, "$");
  return hit ?? { canary, location: "text", key: "body", offset: bodyOffset };
};

function findInJson(value: unknown, canary: string, path: string): CanaryMatch | null {
  if (typeof value === "string") {
    const offset = value.indexOf(canary);
    return offset >= 0 ? { canary, location: "json", key: path, offset } : null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = findInJson(value[i], canary, `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      const keyOffset = key.indexOf(canary);
      if (keyOffset >= 0) return { canary, location: "json", key: `${path}{key}`, offset: keyOffset };
      const hit = findInJson(child, canary, /^[A-Za-z_$][\w$]*$/.test(key) ? `${path}.${key}` : `${path}[${JSON.stringify(key)}]`);
      if (hit) return hit;
    }
  }
  return null;
}
