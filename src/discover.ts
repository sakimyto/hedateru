// SPDX-License-Identifier: MIT
// Static scan of Next.js route handlers and Server Actions for authz hints. Reads files, never runs them.
// Symlinks are skipped, every file must resolve inside the root, and each read is bounded.
import { lstatSync, readdirSync, realpathSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";
import { readBoundedFile } from "./bounded-read.ts";
import type { TargetProbeSpec } from "./types.ts";

export type SourceHintKind = "service-role" | "admin-client" | "missing-tenant-filter";

export interface SourceHint {
  readonly kind: SourceHintKind;
  readonly line: number;
  /** `file:line`, relative to the scanned root. */
  readonly sourceHint: string;
  readonly offset?: number;
}

export interface DiscoveredSource {
  /** Posix path relative to the scanned root. */
  readonly file: string;
  readonly kind: "route-handler" | "server-action";
  /** `/api/...` for route handlers, null for Server Actions. */
  readonly routePath: string | null;
  readonly exports: readonly { readonly name: string; readonly line: number; readonly endLine?: number; readonly start?: number; readonly end?: number }[];
  readonly hints: readonly SourceHint[];
}

export const MAX_SOURCE_BYTES = 256 * 1024;
const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".turbo", ".vercel"]);
const CODE_FILE = /\.(?:ts|tsx|js|jsx|mjs)$/;
const ROUTE_FILE = /(?:^|\/)app\/(api\/(?:.+\/)?)route\.(?:ts|tsx|js|mjs)$/;
const ACTION_PATH = /(?:^|\/)app\/(?:.+\/)?actions\.(?:ts|tsx|js)$|(?:^|\/)src\/actions\/.+\.(?:ts|tsx|js)$/;
const QUERY = /\.from\(|\.select\(|\bprisma\.\w+\.\w+\(|\b(?:SELECT|UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s/;
const TENANT_SCOPE = /tenant|org_?id|organization|workspace_?id/i;
const LINE_HINTS: readonly [SourceHintKind, RegExp][] = [
  ["service-role", /service_role|SERVICE_ROLE/],
  ["admin-client", /\bcreateAdminClient\b|\bsupabaseAdmin\b|\badminClient\b/],
];
const GLOBAL_LINE_HINTS: readonly [SourceHintKind, RegExp][] = LINE_HINTS.map(([kind, re]) => [
  kind,
  new RegExp(re.source, `${re.flags.replace("g", "")}g`),
]);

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
    const routePath = route ? `/${route[1]!.split("/").filter((s) => s && !/^\(.*\)$/.test(s)).join("/")}` : null;
    const kind: DiscoveredSource["kind"] = route ? "route-handler" : "server-action";
    const exports = extractExports(file, text);
    if (!exports) {
      // Skip only the unparseable file (e.g. RangeError on extreme nesting) so other files still report hints.
      found.push({ file, kind, routePath, exports: [], hints: [] });
      continue;
    }
    const lines = text.split("\n");
    const lineStarts: number[] = [];
    let pos = 0;
    for (const line of lines) {
      lineStarts.push(pos);
      pos += line.length + 1;
    }
    const lineOfOffset = (offset: number): number => {
      let lo = 0;
      let hi = lineStarts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (lineStarts[mid]! <= offset) lo = mid;
        else hi = mid - 1;
      }
      return lo + 1;
    };
    const hints: SourceHint[] = [];
    const hint = (kind: SourceHintKind, lineNum: number, offset: number) =>
      hints.push({ kind, line: lineNum, sourceHint: `${file}:${lineNum}`, offset });
    lines.forEach((line, i) => {
      const base = lineStarts[i]!;
      for (const [kind, pattern] of GLOBAL_LINE_HINTS) {
        for (const m of line.matchAll(pattern)) hint(kind, i + 1, base + m.index!);
      }
    });
    // A query with no tenant scope, judged per isolated AST character span: module prologue and each export.
    const checkScope = (startOffset: number, endOffset: number) => {
      const slice = text.slice(startOffset, endOffset);
      const firstQuery = QUERY.exec(slice);
      if (firstQuery && !TENANT_SCOPE.test(slice)) {
        const offset = startOffset + firstQuery.index;
        hint("missing-tenant-filter", lineOfOffset(offset), offset);
      }
    };
    checkScope(0, exports[0] ? exports[0].start : text.length);
    for (const exp of exports) checkScope(exp.start, exp.end);
    hints.sort((a, b) => (a.offset ?? 0) - (b.offset ?? 0) || a.line - b.line);
    found.push({ file, kind, routePath, exports, hints });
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

/** A hint inside exactly this export's AST character/line span, else the export line itself. */
function pickLine(
  source: DiscoveredSource,
  handler: { readonly name: string; readonly line: number; readonly endLine?: number; readonly start?: number; readonly end?: number },
): string {
  const nextExport = source.exports.find((e) => e.line > handler.line)?.line ?? Infinity;
  const endLine = handler.endLine ?? nextExport - 1;
  const inside =
    handler.start !== undefined && handler.end !== undefined
      ? source.hints.find((h) => (h.offset !== undefined ? h.offset >= handler.start! && h.offset < handler.end! : h.line >= handler.line && h.line <= endLine))
      : source.hints.find((h) => h.line >= handler.line && h.line <= endLine);
  return inside?.sourceHint ?? `${source.file}:${handler.line}`;
}

function scriptKindOf(file: string): ts.ScriptKind {
  if (file.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (file.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (file.endsWith(".js") || file.endsWith(".mjs")) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function unwrapExpr(expr: ts.Expression): ts.Expression {
  let cur = expr;
  for (;;) {
    if (
      ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isSatisfiesExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isTypeAssertionExpression(cur)
    ) {
      cur = cur.expression;
      continue;
    }
    return cur;
  }
}

function staticPropName(name: ts.PropertyName): string | null {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text;
  if (ts.isComputedPropertyName(name)) {
    const inner = unwrapExpr(name.expression);
    if (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) return inner.text;
  }
  return null;
}

function resolveObjectLiteralProperty(obj: ts.ObjectLiteralExpression, propName: string): ts.ObjectLiteralElementLike | null {
  let matched: ts.ObjectLiteralElementLike | null = null;
  for (const prop of obj.properties) {
    if (ts.isSpreadAssignment(prop)) {
      matched = null; // A later spread may overwrite the static property.
      continue;
    }
    if (prop.name && ts.isComputedPropertyName(prop.name) && staticPropName(prop.name) === null) {
      matched = null; // A later dynamic computed property may overwrite any earlier key.
      continue;
    }
    if (ts.isSetAccessorDeclaration(prop) && staticPropName(prop.name) === propName) {
      if (!matched || !ts.isGetAccessorDeclaration(matched)) matched = null;
      continue;
    }
    if (
      (ts.isPropertyAssignment(prop) ||
        ts.isMethodDeclaration(prop) ||
        ts.isShorthandPropertyAssignment(prop) ||
        ts.isGetAccessorDeclaration(prop)) &&
      staticPropName(prop.name) === propName
    ) {
      matched = prop;
    }
  }
  return matched;
}

interface ExportSpan {
  readonly name: string;
  readonly line: number;
  readonly endLine: number;
  readonly start: number;
  readonly end: number;
}

/** Exact 1-based line and 0-based char [start, end) spans of top-level exported handlers/actions via TypeScript AST; null on parser overflow. */
function extractExports(file: string, text: string): ExportSpan[] | null {
  try {
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, scriptKindOf(file));
    const spanOf = (node: ts.Node) => {
      const start = node.getStart(sf);
      const end = node.getEnd();
      return {
        line: sf.getLineAndCharacterOfPosition(start).line + 1,
        endLine: sf.getLineAndCharacterOfPosition(end).line + 1,
        start,
        end,
      };
    };
    const out: ExportSpan[] = [];
    for (const stmt of sf.statements) {
      if (!ts.canHaveModifiers(stmt) || !ts.getModifiers(stmt)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) continue;
      if (ts.isFunctionDeclaration(stmt) && stmt.name) {
        if (!stmt.body) continue; // skip bodyless overload signatures
        out.push({ name: stmt.name.text, ...spanOf(stmt) });
      } else if (ts.isVariableStatement(stmt)) {
        const decls = stmt.declarationList.declarations;
        for (const decl of decls) {
          const span = decls.length === 1 ? spanOf(stmt) : spanOf(decl);
          if (ts.isIdentifier(decl.name)) {
            out.push({ name: decl.name.text, ...span });
          } else if (ts.isObjectBindingPattern(decl.name)) {
            const initExpr = decl.initializer ? unwrapExpr(decl.initializer) : null;
            const objLit = initExpr && ts.isObjectLiteralExpression(initExpr) ? initExpr : null;
            for (const el of decl.name.elements) {
              if (el.dotDotDotToken || !ts.isIdentifier(el.name)) continue;
              const propName = el.propertyName ? staticPropName(el.propertyName) : el.name.text;
              const prop = objLit && propName !== null ? resolveObjectLiteralProperty(objLit, propName) : null;
              if (prop) {
                out.push({ name: el.name.text, ...spanOf(prop) });
              } else {
                const start = el.name.getStart(sf);
                const end = el.name.getEnd();
                const elLine = sf.getLineAndCharacterOfPosition(start).line + 1;
                out.push({ name: el.name.text, line: elLine, endLine: elLine, start, end });
              }
            }
          }
        }
      }
    }
    return out.sort((a, b) => a.start - b.start);
  } catch {
    return null;
  }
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
