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
  readonly exports: readonly { readonly name: string; readonly line: number; readonly endLine?: number }[];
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
    const exports: { name: string; line: number; endLine: number }[] = [];
    const hints: SourceHint[] = [];
    const hint = (kind: SourceHintKind, index: number) => hints.push({ kind, line: index + 1, sourceHint: `${file}:${index + 1}` });
    lines.forEach((line, i) => {
      const exported = EXPORT.exec(line);
      if (exported) exports.push({ name: exported[1]!, line: i + 1, endLine: exportBlockEnd(lines, i) });
      for (const [kind, pattern] of LINE_HINTS) if (pattern.test(line)) hint(kind, i);
    });
    // A query with no tenant scope, judged per isolated block: module prologue and each export's true brace range.
    const checkScope = (startIdx: number, endExclusive: number) => {
      const block = lines.slice(startIdx, endExclusive);
      const firstQuery = block.findIndex((line) => QUERY.test(line));
      if (firstQuery >= 0 && !block.some((line) => TENANT_SCOPE.test(line))) hint("missing-tenant-filter", startIdx + firstQuery);
    };
    checkScope(0, exports[0] ? exports[0].line - 1 : lines.length);
    for (const exp of exports) checkScope(exp.line - 1, exp.endLine);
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

/** A hint inside exactly this export's brace block, else the export line itself. */
function pickLine(source: DiscoveredSource, handler: { readonly name: string; readonly line: number; readonly endLine?: number }): string {
  const nextExport = source.exports.find((e) => e.line > handler.line)?.line ?? Infinity;
  const end = handler.endLine !== undefined ? Math.min(handler.endLine, nextExport - 1) : nextExport - 1;
  const inside = source.hints.find((h) => h.line >= handler.line && h.line <= end);
  return inside?.sourceHint ?? `${source.file}:${handler.line}`;
}

/** 1-based inclusive end line of an export starting at `startIndex` (0-based), ignoring strings/comments. */
function exportBlockEnd(lines: readonly string[], startIndex: number): number {
  const isFunctionDecl = /^\s*export\s+(?:default\s+)?(?:async\s+)?function\b/.test(lines[startIndex]!);
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let angleDepth = 0;
  let funcExprMode = false;
  let inBody = false;
  let sawParamOpen = false;
  let sawParamClose = false;
  let lastSigToken: ":" | "|" | "&" | "=>" | "other" = "other";
  let sawEquals = false;
  let lastCodeLine = "";
  let inBlockComment = false;
  let quote: "'" | '"' | null = null;
  let inTemplate = false;
  const templateBraceDepths: number[] = [];

  for (let lineIdx = startIndex; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx]!;
    if (lineIdx > startIndex && !inBlockComment && !quote && !inTemplate && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0 && !inBody) {
      if (EXPORT.test(line)) return lineIdx;
    }
    let codeEnd = 0;
    let i = 0;
    while (i < line.length) {
      const ch = line[i]!;
      const next = line[i + 1];
      if (inBlockComment) {
        if (ch === "*" && next === "/") {
          inBlockComment = false;
          i += 2;
        } else i++;
        continue;
      }
      if (quote) {
        if (ch === "\\") {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i++;
        continue;
      }
      if (inTemplate) {
        if (ch === "\\") {
          i += 2;
          continue;
        }
        if (ch === "$" && next === "{") {
          templateBraceDepths.push(braceDepth);
          braceDepth++;
          inTemplate = false;
          i += 2;
          continue;
        }
        if (ch === "`") inTemplate = false;
        i++;
        continue;
      }
      if (ch === "/" && next === "/") break;
      if (ch === "/" && next === "*") {
        inBlockComment = true;
        i += 2;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        lastSigToken = "other";
        i++;
        continue;
      }
      if (ch === "`") {
        inTemplate = true;
        lastSigToken = "other";
        i++;
        continue;
      }
      if (!/\s/.test(ch)) codeEnd = i + 1;

      if (
        !isFunctionDecl &&
        !funcExprMode &&
        sawEquals &&
        parenDepth === 0 &&
        bracketDepth === 0 &&
        braceDepth === 0 &&
        line.startsWith("function", i) &&
        !/[A-Za-z0-9_$]/.test(line[i - 1] ?? "") &&
        !/[A-Za-z0-9_$]/.test(line[i + 8] ?? "")
      ) {
        funcExprMode = true;
        sawParamOpen = false;
        sawParamClose = false;
        angleDepth = 0;
        lastSigToken = "other";
        i += 8;
        continue;
      }

      if (isFunctionDecl || funcExprMode) {
        if (!inBody) {
          if (ch === "(") {
            parenDepth++;
            sawParamOpen = true;
          } else if (ch === ")" && parenDepth > 0) {
            parenDepth--;
            if (parenDepth === 0 && sawParamOpen && !sawParamClose) {
              sawParamClose = true;
              angleDepth = 0;
              lastSigToken = "other";
            }
          } else if (ch === "[") bracketDepth++;
          else if (ch === "]" && bracketDepth > 0) bracketDepth--;
          else if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
            if (ch === "<") {
              angleDepth++;
              lastSigToken = "other";
            } else if (ch === ">" && line[i - 1] !== "=" && angleDepth > 0) {
              angleDepth--;
              lastSigToken = "other";
            } else if (ch === "=" && next === ">") {
              lastSigToken = "=>";
              i += 2;
              continue;
            } else if (ch === ":" || ch === "|" || ch === "&") {
              lastSigToken = ch;
            } else if (ch === "{") {
              if (sawParamClose && angleDepth === 0 && lastSigToken !== ":" && lastSigToken !== "|" && lastSigToken !== "&" && lastSigToken !== "=>") {
                inBody = true;
                braceDepth = 1;
              } else {
                braceDepth++;
                lastSigToken = "other";
              }
            } else if (ch === ";" && angleDepth === 0) {
              return lineIdx + 1;
            } else if (!/\s/.test(ch)) {
              lastSigToken = "other";
            }
          } else if (ch === "{") {
            braceDepth++;
          } else if (ch === "}" && braceDepth > 0) {
            braceDepth--;
            if (templateBraceDepths.length > 0 && braceDepth === templateBraceDepths[templateBraceDepths.length - 1]) {
              templateBraceDepths.pop();
              inTemplate = true;
            } else if (braceDepth === 0) {
              lastSigToken = "other";
            }
          }
        } else {
          if (ch === "{") braceDepth++;
          else if (ch === "}" && braceDepth > 0) {
            braceDepth--;
            if (templateBraceDepths.length > 0 && braceDepth === templateBraceDepths[templateBraceDepths.length - 1]) {
              templateBraceDepths.pop();
              inTemplate = true;
            } else if (braceDepth === 0) {
              if (isFunctionDecl) return lineIdx + 1;
              inBody = false;
              funcExprMode = false;
              sawParamOpen = false;
              sawParamClose = false;
              angleDepth = 0;
              lastSigToken = "other";
            }
          }
        }
        i++;
        continue;
      }

      // Variable export (`export const` / `export let`)
      if (ch === "(") parenDepth++;
      else if (ch === ")" && parenDepth > 0) parenDepth--;
      else if (ch === "[") bracketDepth++;
      else if (ch === "]" && bracketDepth > 0) bracketDepth--;
      else if (ch === "{") braceDepth++;
      else if (ch === "}" && braceDepth > 0) {
        braceDepth--;
        if (templateBraceDepths.length > 0 && braceDepth === templateBraceDepths[templateBraceDepths.length - 1]) {
          templateBraceDepths.pop();
          inTemplate = true;
        }
      } else if (parenDepth === 0 && bracketDepth === 0 && braceDepth === 0) {
        if (ch === "=" && next !== "=" && next !== ">" && line[i - 1] !== "!" && line[i - 1] !== "<" && line[i - 1] !== ">") {
          sawEquals = true;
        } else if (ch === ";") {
          return lineIdx + 1;
        }
      }
      i++;
    }

    const trimmedCode = line.slice(0, codeEnd).trimEnd();
    if (trimmedCode.length > 0) lastCodeLine = trimmedCode;

    if (!isFunctionDecl && !funcExprMode && !inBlockComment && !quote && !inTemplate && sawEquals && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0) {
      const nextCode = nextCodeLine(lines, lineIdx + 1);
      const nextContinues = nextCode !== null && /^\s*(?:\.|,|\?|:|&&|\|\||\?\?|=>|\+|-|\(|\[|\)|\]|\}|as\b|satisfies\b)/.test(nextCode);
      if (!continuesCodeLine(lastCodeLine) && !nextContinues) return lineIdx + 1;
    }
  }
  return lines.length;
}

function continuesCodeLine(code: string): boolean {
  if (!code) return false;
  if (/(?:=>|\s>+|[=,:(?\[{.&|<*/%^~])$/.test(code)) return true;
  if (/(?:^|[^+])\+$|(?:^|[^-])-$/.test(code)) return true;
  if (/(?:^|[\s=,:(\[{.?&|<>+\-*/%^~])!$/.test(code)) return true;
  return /(?:^|[\s(\[{=,:;?])(?:as|satisfies|await|typeof|new|in|of|instanceof)$/.test(code);
}

function nextCodeLine(lines: readonly string[], startIdx: number): string | null {
  let inBlock = false;
  for (let i = startIdx; i < lines.length; i++) {
    let s = lines[i]!;
    if (inBlock) {
      const end = s.indexOf("*/");
      if (end < 0) continue;
      s = s.slice(end + 2);
      inBlock = false;
    }
    for (;;) {
      s = s.trimStart();
      if (!s || s.startsWith("//")) {
        s = "";
        break;
      }
      if (s.startsWith("/*")) {
        const end = s.indexOf("*/", 2);
        if (end < 0) {
          inBlock = true;
          s = "";
          break;
        }
        s = s.slice(end + 2);
        continue;
      }
      break;
    }
    if (s.trim()) return s.trim();
  }
  return null;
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
