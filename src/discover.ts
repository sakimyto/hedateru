// SPDX-License-Identifier: MIT
// Static scan of Next.js route handlers and Server Actions for authz hints. Reads files, never runs them.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { TargetProbeSpec } from "./types.ts";

export type SourceHintKind = "service-role" | "admin-client" | "missing-tenant-filter";

export interface SourceHint {
  readonly kind: SourceHintKind;
  readonly line: number;
  /** `file:line`, relative to the scanned root. */
  readonly sourceHint: string;
}

export interface DiscoveredSource {
  /** Posix path relative to the scanned root. */
  readonly file: string;
  readonly kind: "route-handler" | "server-action";
  /** `/api/...` for route handlers, null for Server Actions. */
  readonly routePath: string | null;
  readonly exports: readonly { readonly name: string; readonly line: number }[];
  readonly hints: readonly SourceHint[];
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".turbo", ".vercel"]);
const CODE_FILE = /\.(?:ts|tsx|js|jsx|mjs)$/;
const ROUTE_FILE = /(?:^|\/)app\/(api\/(?:.+\/)?)route\.(?:ts|tsx|js|mjs)$/;
const ACTION_PATH = /(?:^|\/)app\/(?:.+\/)?actions\.(?:ts|tsx|js)$|(?:^|\/)src\/actions\/.+\.(?:ts|tsx|js)$/;
const USE_SERVER = /^(?:\s|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)*["']use server["']/;
const EXPORT = /^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function\*?\s+|const\s+|let\s+)([A-Za-z_$][\w$]*)/;
const QUERY = /\.from\(|\.select\(|\bprisma\.\w+\.\w+\(|\b(?:SELECT|UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s/;
const TENANT_SCOPE = /tenant|org_?id|organization|workspace_?id/i;
const LINE_HINTS: readonly [SourceHintKind, RegExp][] = [
  ["service-role", /service_role|SERVICE_ROLE/],
  ["admin-client", /\bcreateAdminClient\b|\bsupabaseAdmin\b|\badminClient\b/],
];

export function discoverProjectSources(rootDir: string): DiscoveredSource[] {
  const found: DiscoveredSource[] = [];
  for (const abs of walk(rootDir)) {
    const file = relative(rootDir, abs).split(sep).join("/");
    const route = ROUTE_FILE.exec(file);
    const text = readFileSync(abs, "utf8");
    const isAction = !route && (USE_SERVER.test(text) || ACTION_PATH.test(file));
    if (!route && !isAction) continue;
    const lines = text.split("\n");
    const exports: { name: string; line: number }[] = [];
    const hints: SourceHint[] = [];
    const hint = (kind: SourceHintKind, index: number) => hints.push({ kind, line: index + 1, sourceHint: `${file}:${index + 1}` });
    lines.forEach((line, i) => {
      const exported = EXPORT.exec(line);
      if (exported) exports.push({ name: exported[1]!, line: i + 1 });
      for (const [kind, pattern] of LINE_HINTS) if (pattern.test(line)) hint(kind, i);
    });
    const firstQuery = lines.findIndex((line) => QUERY.test(line));
    if (firstQuery >= 0 && !TENANT_SCOPE.test(text)) hint("missing-tenant-filter", firstQuery);
    hints.sort((a, b) => a.line - b.line);
    found.push({
      file,
      kind: route ? "route-handler" : "server-action",
      routePath: route ? `/${route[1]!.split("/").filter((s) => s && !/^\(.*\)$/.test(s)).join("/")}` : null,
      exports,
      hints,
    });
  }
  return found.sort((a, b) => a.file.localeCompare(b.file));
}

/** Best `file:line` for a probe: a hint inside the matching handler, else the handler itself. */
export function resolveSourceHint(sources: readonly DiscoveredSource[], target: Pick<TargetProbeSpec, "id" | "method" | "path">): string | null {
  const pathname = target.path.split("?")[0]!;
  const route = sources.find((s) => s.kind === "route-handler" && s.routePath && routeMatches(s.routePath, pathname));
  if (route) return pickLine(route, route.exports.find((e) => e.name === target.method)?.name);
  const names = new Set([camel(pathname.split("/").filter(Boolean).pop() ?? ""), camel(target.id)].filter(Boolean));
  for (const source of sources) {
    if (source.kind !== "server-action") continue;
    const exported = source.exports.find((e) => names.has(e.name.toLowerCase()) || names.has(e.name.toLowerCase().replace(/action$/, "")));
    if (exported) return pickLine(source, exported.name);
  }
  return null;
}

function pickLine(source: DiscoveredSource, exportName: string | undefined): string {
  const index = source.exports.findIndex((e) => e.name === exportName);
  const start = index >= 0 ? source.exports[index]!.line : 1;
  const end = index >= 0 ? (source.exports[index + 1]?.line ?? Infinity) : Infinity;
  const inside = source.hints.find((h) => h.line >= start && h.line < end) ?? source.hints.find((h) => h.line < start);
  return inside?.sourceHint ?? `${source.file}:${start}`;
}

function routeMatches(routePath: string, pathname: string): boolean {
  const want = routePath.split("/").filter(Boolean);
  const got = pathname.split("/").filter(Boolean);
  for (let i = 0; i < want.length; i++) {
    const seg = want[i]!;
    if (/^\[\[?\.\.\./.test(seg)) return true;
    if (got[i] === undefined) return false;
    if (/^\[.+\]$/.test(seg) || /^\{.+\}$/.test(got[i]!)) continue;
    if (seg !== got[i]) return false;
  }
  return want.length === got.length;
}

function camel(value: string): string {
  return value.toLowerCase().replace(/[-_\s]+(.)/g, (_, c: string) => c).replace(/[^a-z0-9]/g, "");
}

function* walk(dir: string): Generator<string> {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries.sort()) {
    if (SKIP_DIRS.has(name)) continue;
    const abs = join(dir, name);
    const stat = statSync(abs, { throwIfNoEntry: false });
    if (!stat) continue;
    if (stat.isDirectory()) yield* walk(abs);
    else if (stat.isFile() && CODE_FILE.test(name) && stat.size < 512 * 1024) yield abs;
  }
}
