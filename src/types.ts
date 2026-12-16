// SPDX-License-Identifier: MIT
import { readFileSync } from "node:fs";

export const TOOL_NAME = "hedateru";

const PACKAGE_METADATA = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
  readonly version: string;
};

export const TOOL_VERSION: string = PACKAGE_METADATA.version;

/** 0 clean, 1 confirmed violation (wins over partial), 2 invalid input, 3 incomplete with no violation. */
export type ExitCode = 0 | 1 | 2 | 3;

export type ViolationCode =
  | "CROSS_TENANT_READ_LEAK"
  | "CROSS_TENANT_WRITE_LEAK"
  | "UNAUTH_READ_LEAK"
  | "CACHE_CROSS_TENANT_LEAK"
  | "STORAGE_CROSS_TENANT_LEAK";

export type InvariantId =
  | "no-cross-tenant-read"
  | "no-cross-tenant-write"
  | "no-unauthenticated-leak"
  | "no-cross-tenant-cache-leak"
  | "no-cross-tenant-storage-leak";

export const INVARIANT_OF: Readonly<Record<ViolationCode, InvariantId>> = {
  CROSS_TENANT_READ_LEAK: "no-cross-tenant-read",
  CROSS_TENANT_WRITE_LEAK: "no-cross-tenant-write",
  UNAUTH_READ_LEAK: "no-unauthenticated-leak",
  CACHE_CROSS_TENANT_LEAK: "no-cross-tenant-cache-leak",
  STORAGE_CROSS_TENANT_LEAK: "no-cross-tenant-storage-leak",
};

export const FIX_HINT: Readonly<Record<ViolationCode, string>> = {
  CROSS_TENANT_READ_LEAK:
    "Scope the query by the session tenant (tenant_id = session.tenantId) in this handler. A service_role/admin client bypasses RLS, and tenant headers from the client must never pick the tenant.",
  CROSS_TENANT_WRITE_LEAK:
    "Add the session tenant to the mutation's WHERE clause and return 404 when no row of that tenant matches.",
  UNAUTH_READ_LEAK: "Reject requests without a valid session before reading any tenant data.",
  CACHE_CROSS_TENANT_LEAK:
    "Key the cache by tenant/session, or send Cache-Control: private with Vary: Cookie, Authorization.",
  STORAGE_CROSS_TENANT_LEAK:
    "Check the object's tenant against the session before serving it, or scope bucket policies by tenant.",
};

export const VIOLATION_CODES = Object.keys(INVARIANT_OF) as ViolationCode[];

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
export type ProbeLayer = "app-server-action" | "api-route" | "storage" | "cache";

/** Who sends a probe. Header and cookie values are credentials and never enter a report. */
export interface PrincipalSpec {
  readonly id: string;
  readonly role: "victim" | "attacker" | "anon";
  readonly tenantId: string | null;
  readonly headers: Readonly<Record<string, string>>;
  readonly cookies: Readonly<Record<string, string>>;
}

/** How the victim plants a canary-bearing resource before the probe. */
export interface SeedSpec {
  readonly method: "POST" | "PUT";
  readonly path: string;
  readonly body?: unknown;
  /** Field of the JSON seed response that holds the new resource id. Default "id". */
  readonly idField?: string;
}

/**
 * One endpoint to probe. `path`, `body`, `writePayload` and `verifyPath` accept the templates
 * {resourceId} and {victimTenant}. {canary} is allowed only in `seed.path`, `seed.body` and
 * `writePayload`, so a reflected request can never pass for a leak.
 * DELETE is always a write probe: it needs `writePayload` and `verifyPath`.
 */
export interface TargetProbeSpec {
  readonly id: string;
  readonly method: HttpMethod;
  readonly path: string;
  readonly layer: ProbeLayer;
  readonly seed: SeedSpec;
  readonly body?: unknown;
  /** Present on write probes: the attacker sends it with the attacker canary. */
  readonly writePayload?: unknown;
  /** Present on write probes: the victim reads this path back to see the mutation. */
  readonly verifyPath?: string;
  readonly sourceHint?: string;
}

export interface HedateruConfig {
  readonly principals: {
    readonly victim: PrincipalSpec;
    readonly attacker: PrincipalSpec;
    readonly anon: PrincipalSpec;
  };
  readonly targets: readonly TargetProbeSpec[];
}

export type ProbeVariant = "attacker" | "attacker+spoof" | "anon";

/** Where a canary matched, stated structurally: never a key, header name or value from the response. */
export type MatchLocation = "json-value" | "json-key" | "text" | "header" | "absent";
/** The role of a matching response header, never its name or value. */
export type HeaderRole = "set-cookie" | "auth" | "location" | "other";

export interface CanaryMatch {
  readonly location: MatchLocation;
  /** JSON nesting depth of the match (root = 0); null outside JSON. */
  readonly depth: number | null;
  readonly headerRole?: HeaderRole;
}

/** Redacted proof: no credential values, no response body, no raw response header text, no query strings. */
export interface Witness {
  readonly principal: ProbeVariant;
  readonly request: {
    readonly method: HttpMethod;
    /** Path template with the query string removed. */
    readonly pathTemplate: string;
    /** Header names only. Values are never recorded. */
    readonly headerNames: readonly string[];
    readonly spoofedHeaders?: readonly string[];
  };
  readonly response: {
    readonly status: number;
    /** Allowlisted `type/subtype`, `"other"` for other syntactically valid MIME types, or null when absent/malformed. */
    readonly mediaType: string | null;
    /** Cache-Control allows a shared cache to store the response (public or s-maxage, not private/no-store). */
    readonly sharedCacheable: boolean;
    readonly varyIncludesCookieOrAuth: boolean;
  };
  readonly match: CanaryMatch;
  /** Set on write probes: the victim readback that showed the attacker's write. */
  readonly readback?: { readonly pathTemplate: string; readonly status: number };
}

export interface RootCause {
  readonly id: string;
  readonly code: ViolationCode;
  readonly invariantId: InvariantId;
  /** `path` is the template with the query string removed. */
  readonly target: { readonly id: string; readonly method: HttpMethod; readonly path: string; readonly layer: ProbeLayer };
  readonly sourceHint: string | null;
  readonly witness: Witness;
  /** Further principals that reproduced the same leak on the same probe. */
  readonly alsoReproducedBy?: readonly ProbeVariant[];
  readonly fixHint: string;
}

export interface SessionDelta {
  readonly fixed: readonly string[];
  /** Still violated, plus prior findings whose probe could not complete this run (never counted fixed). */
  readonly remaining: readonly string[];
  readonly newlyIntroduced: readonly string[];
}

export interface IncompleteProbe {
  readonly targetId: string;
  readonly variant: ProbeVariant | "victim-seed" | "victim-control" | "victim-readback";
  readonly reason: string;
}

export interface VerifyReport {
  readonly tool: "hedateru";
  readonly version: string;
  readonly partial: boolean;
  readonly summary: {
    readonly errorCount: number;
    readonly incompleteCount: number;
    readonly checksRun: number;
  };
  readonly rootCauses: readonly RootCause[];
  readonly incomplete: readonly IncompleteProbe[];
  readonly delta?: SessionDelta;
}

export function exitCodeOf(report: VerifyReport): ExitCode {
  if (report.summary.errorCount > 0) return 1;
  if (report.partial || report.summary.checksRun === 0) return 3;
  return 0;
}
