// SPDX-License-Identifier: MIT
// Static scan of Next.js route handlers and Server Actions for authz hints. Reads files, never runs them.
// Symlinks are skipped, every file must resolve inside the root, and each read is bounded.
import { lstatSync, readdirSync, realpathSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { readBoundedFile } from "./bounded-read.ts";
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

export const MAX_SOURCE_BYTES = 256 * 1024;
const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".turbo", ".vercel"]);
const CODE_FILE = /\.(?:ts|tsx|js|jsx|mjs)$/;
const ROUTE_FILE = /(?:^|\/)app\/(api\/(?:.+\/)?)route\.(?:ts|tsx|js|mjs)$/;
const ACTION_PATH = /(?:^|\/)app\/(?:.+\/)?actions\.(?:ts|tsx|js)$|(?:^|\/)src\/actions\/.+\.(?:ts|tsx|js)$/;
const EXPORT = /^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function\*?\s+|const\s+|let\s+)([A-Za-z_$][\w$]*)/;
const QUERY = /\.from\(|\.select\(|\bprisma\.\w+\.\w+\(|\b(?:SELECT|UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s/;
const TENANT_SCOPE = /tenant|org_?id|organization|workspace_?id/i;
const LINE_HINTS: readonly [SourceHintKind, RegExp][] = [
  ["service-role", /service_role|SERVICE_ROLE/],
  ["admin-client", /\bcreateAdminClient\b|\bsupabaseAdmin\b|\badminClient\b/],
];

/** True when the file's directive prologue holds "use server". One left-to-right pass, no backtracking. */
export function hasUseServerDirective(text: string): boolean {
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  for (;;) {
    while (i < text.length && /\s/.test(text[i]!)) i++;
    if (text.startsWith("//", i)) {
      const newline = text.indexOf("\n", i);
      if (newline < 0) return false;
      i = newline + 1;
      continue;
    }
    if (text.startsWith("/*", i)) {
      const close = text.indexOf("*/", i + 2);
      if (close < 0) return false;
      i = close + 2;
      continue;
    }
    const quote = text[i];
    if (quote !== '"' && quote !== "'") return false;
    const close = text.indexOf(quote, i + 1);
    if (close < 0) return false;
    const directive = text.slice(i + 1, close);
    if (directive === "use server") return true;
    if (!/^[\w -]*$/.test(directive)) return false;
    i = close + 1;
    while (text[i] === " " || text[i] === "\t") i++;
    if (text[i] === ";") i++;
  }
}

export function discoverProjectSources(rootDir: string): DiscoveredSource[] {
  let root: string;
  try {
    root = realpathSync(rootDir);
  } catch {
    return [];
  }
  const found: DiscoveredSource[] = [];
  for (const abs of walk(root, root)) {
    const read = readBoundedFile(abs, MAX_SOURCE_BYTES, { noFollow: true });
    if (!read.ok) continue;
    const text = read.text;
    const file = relative(root, abs).split(sep).join("/");
    const route = ROUTE_FILE.exec(file);
    const isAction = !route && (hasUseServerDirective(text) || ACTION_PATH.test(file));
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
    // A query with no tenant scope, judged per block: the module prologue, then each export up to the next.
    const starts = [0, ...exports.map((e) => e.line - 1)];
    starts.forEach((start, b) => {
      const block = lines.slice(start, starts[b + 1] ?? lines.length);
      const firstQuery = block.findIndex((line) => QUERY.test(line));
      if (firstQuery >= 0 && !block.some((line) => TENANT_SCOPE.test(line))) hint("missing-tenant-filter", start + firstQuery);
    });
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

/** Best `file:line` for a probe: a hint inside the handler of exactly this method or action, else the handler itself. */
export function resolveSourceHint(sources: readonly DiscoveredSource[], target: Pick<TargetProbeSpec, "id" | "method" | "path">): string | null {
  const pathname = target.path.split("?")[0]!;
  const routes = sources.filter((s) => s.kind === "route-handler" && s.routePath && routeMatches(s.routePath, pathname));
  // Next.js prefers static segments over [param] over [...catchAll]: so does the hint.
  const route = routes.sort((a, b) => compareSpecificity(a.routePath!, b.routePath!))[0];
  if (route) {
    const handler = route.exports.find((e) => e.name === target.method);
    return handler ? pickLine(route, handler) : null;
  }
  const names = new Set([camel(pathname.split("/").filter(Boolean).pop() ?? ""), camel(target.id)].filter(Boolean));
  for (const source of sources) {
    if (source.kind !== "server-action") continue;
    const exported = source.exports.find((e) => names.has(e.name.toLowerCase()) || names.has(e.name.toLowerCase().replace(/action$/, "")));
    if (exported) return pickLine(source, exported);
  }
  return null;
}

/** A hint inside this export's block, else a module-level hint above every export, else the export line. Never another export's block. */
function pickLine(source: DiscoveredSource, handler: { readonly name: string; readonly line: number }): string {
  const next = source.exports.find((e) => e.line > handler.line)?.line ?? Infinity;
  const firstExport = source.exports[0]?.line ?? Infinity;
  const inside = source.hints.find((h) => h.line >= handler.line && h.line < next) ?? source.hints.find((h) => h.line < firstExport);
  return inside?.sourceHint ?? `${source.file}:${handler.line}`;
}

type SegmentKind = "static" | "dynamic" | "catch-all" | "optional-catch-all";
const RANK: Readonly<Record<SegmentKind, number>> = { static: 0, dynamic: 1, "catch-all": 2, "optional-catch-all": 3 };

function segmentKind(seg: string): SegmentKind {
  if (seg.startsWith("[[...")) return "optional-catch-all";
  if (seg.startsWith("[...")) return "catch-all";
  if (/^\[.+\]$/.test(seg)) return "dynamic";
  return "static";
}

function compareSpecificity(a: string, b: string): number {
  const x = a.split("/").filter(Boolean);
  const y = b.split("/").filter(Boolean);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === undefined || y[i] === undefined) return x[i] === undefined ? 1 : -1;
    const d = RANK[segmentKind(x[i]!)] - RANK[segmentKind(y[i]!)];
    if (d) return d;
  }
  return 0;
}

function routeMatches(routePath: string, pathname: string): boolean {
  const want = routePath.split("/").filter(Boolean);
  const got = pathname.split("/").filter(Boolean);
  for (let i = 0; i < want.length; i++) {
    const kind = segmentKind(want[i]!);
    if (kind === "optional-catch-all") return true;
    if (kind === "catch-all") return got.length > i;
    if (got[i] === undefined) return false;
    if (kind === "dynamic") continue;
    // A {template} segment stands for a runtime value, so it only fills a [param].
    if (want[i] !== got[i]) return false;
  }
  return want.length === got.length;
}

function camel(value: string): string {
  return value.toLowerCase().replace(/[-_\s]+(.)/g, (_, c: string) => c).replace(/[^a-z0-9]/g, "");
}

function* walk(dir: string, root: string): Generator<string> {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries.sort()) {
    if (SKIP_DIRS.has(name)) continue;
    const abs = join(dir, name);
    let stat;
    try {
      stat = lstatSync(abs);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) continue;
    if (!isInside(abs, root)) continue;
    if (stat.isDirectory()) yield* walk(abs, root);
    else if (stat.isFile() && CODE_FILE.test(name) && stat.size <= MAX_SOURCE_BYTES) yield abs;
  }
}

function isInside(abs: string, root: string): boolean {
  let real: string;
  try {
    real = realpathSync(abs);
  } catch {
    return false;
  }
  return real === root || real.startsWith(root.endsWith(sep) ? root : root + sep);
}
