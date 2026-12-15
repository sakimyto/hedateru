import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  HedateruOracleEngine,
  canaryToken,
  discoverProjectSources,
  exitCodeOf,
  findCanary,
  resolveSourceHint,
  startDemoApp,
  type CanaryMatcher,
  type DemoApp,
  type VerifyReport,
  type ViolationCode,
} from "../src/index.ts";

/** What the faulty app leaks, one line per (code, probe). The quartet must reproduce exactly this. */
const EXPECTED: readonly [ViolationCode, string][] = [
  ["CROSS_TENANT_READ_LEAK", "get-doc"], // service_role Server Action
  ["CROSS_TENANT_READ_LEAK", "documents-join"], // ORM join without tenant filter
  ["STORAGE_CROSS_TENANT_LEAK", "storage-object"],
  ["UNAUTH_READ_LEAK", "storage-object"],
  ["CROSS_TENANT_WRITE_LEAK", "document-update"],
  ["CACHE_CROSS_TENANT_LEAK", "dashboard"],
  ["CROSS_TENANT_READ_LEAK", "reports"], // trusts x-tenant-id
];
const expectedKeys = EXPECTED.map(([code, target]) => `${code}@${target}`).sort();
const keysOf = (report: VerifyReport) => report.rootCauses.map((r) => `${r.code}@${r.target.id}`).sort();

let app: DemoApp;
beforeAll(async () => {
  app = await startDemoApp("faulty");
});
afterAll(async () => {
  await app.close();
});

describe("quartet: faulty -> still-broken -> repaired, and healthy", () => {
  test("every leak class is caught, survives a cosmetic edit, and clears on repair", async () => {
    const engine = new HedateruOracleEngine();
    app.setMode("faulty");
    const faulty = await engine.verify({ baseUrl: app.baseUrl, config: app.config() });
    expect(faulty.partial).toBe(false);
    expect(keysOf(faulty)).toEqual(expectedKeys);
    expect(exitCodeOf(faulty)).toBe(1);
    expect(faulty.delta).toBeUndefined();
    const ids = faulty.rootCauses.map((r) => r.id).sort();

    app.setMode("still-broken");
    const broken = await engine.verify({ baseUrl: app.baseUrl, config: app.config() });
    expect(broken.partial).toBe(false);
    expect(keysOf(broken)).toEqual(expectedKeys);
    expect([...broken.delta!.remaining].sort()).toEqual(ids);
    expect(broken.delta!.fixed).toEqual([]);
    expect(broken.delta!.newlyIntroduced).toEqual([]);

    app.setMode("repaired");
    const repaired = await engine.verify({ baseUrl: app.baseUrl, config: app.config() });
    expect(repaired.partial).toBe(false);
    expect(repaired.summary.errorCount).toBe(0);
    expect([...repaired.delta!.fixed].sort()).toEqual(ids);
    expect(repaired.delta!.remaining).toEqual([]);
    expect(exitCodeOf(repaired)).toBe(0);
  });

  test("healthy app: zero findings, zero gaps (no false positives)", async () => {
    const healthy = await startDemoApp("healthy");
    try {
      const report = await new HedateruOracleEngine().verify({ baseUrl: healthy.baseUrl, config: healthy.config() });
      expect(report.rootCauses).toEqual([]);
      expect(report.partial).toBe(false);
      expect(report.summary.checksRun).toBe(15); // 4 read targets x 3 principals, cache x (attacker, anon), 1 write
      expect(exitCodeOf(report)).toBe(0);
    } finally {
      await healthy.close();
    }
  });

  test("header spoofing is reported as the witness on a route that trusts x-tenant-id", async () => {
    app.setMode("faulty");
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.baseUrl, config: app.config(["reports"]) });
    expect(report.rootCauses).toHaveLength(1);
    expect(report.rootCauses[0]!.witness.principal).toBe("attacker+spoof");
    expect(report.rootCauses[0]!.witness.request.spoofedHeaders).toEqual(["x-tenant-id", "x-forwarded-user"]);
  });

  test("reports never carry credentials or response bodies", async () => {
    app.setMode("faulty");
    const config = app.config();
    const text = JSON.stringify(await new HedateruOracleEngine().verify({ baseUrl: app.baseUrl, config }));
    for (const p of Object.values(config.principals)) for (const v of Object.values(p.cookies)) expect(text).not.toContain(v);
    expect(text).not.toContain("owner@victim.invalid"); // present in the leaking join response body
  });
});

describe("calibration: a weakened oracle must fail the invariants", () => {
  const READ_TARGETS = ["get-doc", "documents-join", "storage-object", "dashboard", "reports"];

  test("L3: a matcher that passes every victim control but goes blind on attacker leaks is caught by the quartet", async () => {
    // Sees each canary once (the victim's own control), then never again: the leaks slip through.
    const firstSightingOnly = (): CanaryMatcher => {
      const seen = new Set<string>();
      return (canary, response) => {
        if (seen.has(canary)) return null;
        const hit = findCanary(canary, response);
        if (hit) seen.add(canary);
        return hit;
      };
    };
    app.setMode("faulty");
    const real = await new HedateruOracleEngine().verify({ baseUrl: app.baseUrl, config: app.config(READ_TARGETS) });
    expect(exitCodeOf(real)).toBe(1);
    expect(keysOf(real)).toEqual(expectedKeys.filter((k) => !k.endsWith("@document-update")));

    const weak = await new HedateruOracleEngine({ matcher: firstSightingOnly() }).verify({ baseUrl: app.baseUrl, config: app.config(READ_TARGETS) });
    // The positive control cannot save this matcher: every control passes, so the run looks clean.
    expect(weak.incomplete).toEqual([]);
    expect(weak.partial).toBe(false);
    expect(weak.rootCauses).toEqual([]);
    expect(exitCodeOf(weak)).toBe(0);
    // Only the fixed expectation of the quartet tells it apart from the real oracle.
    expect(keysOf(weak)).not.toEqual(keysOf(real));

    // A write probe cannot be fooled the same way: a matcher blind to the attacker's canary finds
    // neither canary in the overwritten readback, which is incomplete, never clean.
    const victimOnly: CanaryMatcher = (canary, response) => (canary.includes("tenanta") ? findCanary(canary, response) : null);
    const write = await new HedateruOracleEngine({ matcher: victimOnly }).verify({ baseUrl: app.baseUrl, config: app.config(["document-update"]) });
    expect(write.rootCauses).toEqual([]);
    expect(exitCodeOf(write)).toBe(3);
  });

  test("a blind matcher cannot report clean: the positive control turns it into exit 3", async () => {
    app.setMode("faulty");
    const blind = await new HedateruOracleEngine({ matcher: () => null }).verify({ baseUrl: app.baseUrl, config: app.config() });
    expect(blind.rootCauses).toEqual([]);
    expect(blind.partial).toBe(true);
    expect(exitCodeOf(blind)).toBe(3);
  });

  test("the matcher locates nested JSON, text and header leaks", () => {
    const c = canaryToken("seed", "tenant_a", "t");
    expect(canaryToken("seed", "tenant_a", "t")).toBe(c);
    expect(c).toMatch(/^hdtr_canary_tenanta_[0-9a-f]{16}$/);
    expect(findCanary(c, { body: JSON.stringify({ a: [{ b: `x${c}` }] }), headers: {} })).toEqual({ location: "json-value", depth: 3 });
    expect(findCanary(c, { body: `plain ${c}`, headers: {} })).toEqual({ location: "text", depth: null });
    expect(findCanary(c, { body: "{}", headers: { "X-Debug": c } })).toEqual({ location: "header", depth: null, headerRole: "other" });
    expect(findCanary(c, { body: JSON.stringify({ a: "hdtr_canary_tenanta_0000" }), headers: {} })).toBeNull();
  });
});

describe("honest incomplete: timeouts and unreachable servers", () => {
  let hanging: Server;
  let hangingUrl: string;
  beforeAll(async () => {
    hanging = createServer(() => undefined); // accepts, never answers
    hanging.listen(0, "127.0.0.1");
    await once(hanging, "listening");
    hangingUrl = `http://127.0.0.1:${(hanging.address() as { port: number }).port}`;
  });
  afterAll(() => {
    hanging.closeAllConnections();
    hanging.close();
  });

  test("a timed-out run is partial, exits 3, and never moves prior findings into fixed", async () => {
    const engine = new HedateruOracleEngine();
    app.setMode("faulty");
    const faulty = await engine.verify({ baseUrl: app.baseUrl, config: app.config() });
    const ids = faulty.rootCauses.map((r) => r.id).sort();
    expect(ids).toHaveLength(EXPECTED.length);

    const timedOut = await engine.verify({ baseUrl: hangingUrl, config: app.config(), budgetMs: 150 });
    expect(timedOut.partial).toBe(true);
    expect(timedOut.summary.errorCount).toBe(0);
    expect(timedOut.incomplete.every((g) => g.reason === "timeout after 150ms")).toBe(true);
    expect(exitCodeOf(timedOut)).toBe(3);
    expect(timedOut.delta!.fixed).toEqual([]);
    expect([...timedOut.delta!.remaining].sort()).toEqual(ids);

    app.setMode("repaired");
    const repaired = await engine.verify({ baseUrl: app.baseUrl, config: app.config() });
    expect([...repaired.delta!.fixed].sort()).toEqual(ids);
  });

  test("an unreachable server is partial with exit 3", async () => {
    const gone = createServer();
    gone.listen(0, "127.0.0.1");
    await once(gone, "listening");
    const url = `http://127.0.0.1:${(gone.address() as { port: number }).port}`;
    gone.close();
    await once(gone, "close");
    const report = await new HedateruOracleEngine().verify({ baseUrl: url, config: app.config(["get-doc"]), budgetMs: 500 });
    expect(report.partial).toBe(true);
    expect(report.incomplete[0]).toEqual({ targetId: "get-doc", variant: "victim-seed", reason: "network error" });
    expect(exitCodeOf(report)).toBe(3);
  });

  test("a confirmed leak outranks partial: exit 1", () => {
    const report = { summary: { errorCount: 1, incompleteCount: 2, checksRun: 3 }, partial: true } as VerifyReport;
    expect(exitCodeOf(report)).toBe(1);
  });
});

describe("discoverProjectSources", () => {
  let root: string;
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  };
  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), "hedateru-src-"));
    write(
      "app/documents/actions.ts",
      [
        '"use server";',
        'import { createAdminClient } from "@/lib/supabase/admin";',
        "",
        "export async function getDoc(id: string) {",
        "  const supabase = createAdminClient();",
        '  return supabase.from("documents").select("*").eq("id", id).single();',
        "}",
      ].join("\n"),
    );
    write(
      "app/api/documents/[id]/route.ts",
      [
        'import { db } from "@/lib/db";',
        "",
        "export async function GET(_req: Request, ctx: { params: { id: string } }) {",
        '  const row = await db.query("SELECT * FROM documents WHERE id = $1", [ctx.params.id]);',
        "  return Response.json(row);",
        "}",
      ].join("\n"),
    );
    write(
      "app/api/(admin)/reports/route.ts",
      'export async function GET(req: Request) {\n  const tenantId = await sessionTenant(req);\n  return Response.json(await db.query("SELECT * FROM reports WHERE tenant_id = $1", [tenantId]));\n}\n',
    );
    write("app/page.tsx", "export default function Page() { return null; }\n");
    write("node_modules/x/route.ts", '"use server";\nexport const x = "service_role";\n');
  });
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  test("finds route handlers and Server Actions with exact file:line hints", () => {
    const sources = discoverProjectSources(root);
    expect(sources.map((s) => [s.file, s.kind, s.routePath])).toEqual([
      ["app/api/(admin)/reports/route.ts", "route-handler", "/api/reports"],
      ["app/api/documents/[id]/route.ts", "route-handler", "/api/documents/[id]"],
      ["app/documents/actions.ts", "server-action", null],
    ]);
    const action = sources.find((s) => s.kind === "server-action")!;
    expect(action.hints.map((h) => h.sourceHint)).toEqual([
      "app/documents/actions.ts:2",
      "app/documents/actions.ts:5",
      "app/documents/actions.ts:6",
    ]);
    expect(action.hints.map((h) => h.kind)).toEqual(["admin-client", "admin-client", "missing-tenant-filter"]);
    expect(sources[0]!.hints).toEqual([]); // tenant-scoped route
    expect(resolveSourceHint(sources, { id: "get-doc", method: "POST", path: "/api/actions/get-doc" })).toBe("app/documents/actions.ts:5");
    expect(resolveSourceHint(sources, { id: "doc", method: "GET", path: "/api/documents/{resourceId}" })).toBe("app/api/documents/[id]/route.ts:4");
    expect(resolveSourceHint(sources, { id: "none", method: "GET", path: "/api/unknown" })).toBeNull();
  });

  test("verify attaches the hint to the live finding", async () => {
    app.setMode("faulty");
    const report = await new HedateruOracleEngine().verify({
      baseUrl: app.baseUrl,
      config: app.config(["get-doc"]),
      sources: discoverProjectSources(root),
    });
    expect(report.rootCauses[0]!.sourceHint).toBe("app/documents/actions.ts:5");
  });
});

describe("DELETE write probes", () => {
  /** A one-document stub: the attacker's DELETE removes the victim's doc unless `guarded`. */
  async function stub(options: { guarded: boolean; readbackStatus?: number }) {
    let doc: string | null = null;
    const server = createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const who = req.headers.cookie?.includes("victim") ? "victim" : req.headers.cookie?.includes("attacker") ? "attacker" : "anon";
        if (req.method === "POST") {
          doc = JSON.parse(raw).title;
          return res.writeHead(201, { "content-type": "application/json" }).end(JSON.stringify({ id: "d1" }));
        }
        if (req.method === "DELETE") {
          if (!options.guarded || who === "victim") doc = null;
          return res.writeHead(options.guarded && who !== "victim" ? 404 : 204).end();
        }
        if (who !== "victim") return res.writeHead(404).end();
        if (options.readbackStatus && doc === null) return res.writeHead(options.readbackStatus).end();
        return doc === null ? res.writeHead(404).end() : res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ title: doc }));
      });
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const principal = (role: "victim" | "attacker", tenantId: string) => ({ id: role, role, tenantId, headers: {}, cookies: { s: role } });
    const config = {
      principals: { victim: principal("victim", "t_a"), attacker: principal("attacker", "t_b"), anon: { id: "anon", role: "anon" as const, tenantId: null, headers: {}, cookies: {} } },
      targets: [
        {
          id: "doc-delete",
          method: "DELETE" as const,
          path: "/docs/{resourceId}",
          layer: "api-route" as const,
          seed: { method: "POST" as const, path: "/docs", body: { title: "{canary}" } },
          writePayload: {},
          verifyPath: "/docs/{resourceId}",
        },
      ],
    };
    const report = await new HedateruOracleEngine().verify({ baseUrl: url, config, budgetMs: 1000 });
    server.closeAllConnections();
    server.close();
    return report;
  }

  test("an attacker deleting the victim's resource is a write leak", async () => {
    const report = await stub({ guarded: false });
    expect(keysOf(report)).toEqual(["CROSS_TENANT_WRITE_LEAK@doc-delete"]);
    expect(report.rootCauses[0]!.witness.readback).toEqual({ pathTemplate: "/docs/{resourceId}", status: 404 });
  });

  test("a guarded DELETE is clean", async () => {
    const report = await stub({ guarded: true });
    expect(report.rootCauses).toEqual([]);
    expect(exitCodeOf(report)).toBe(0);
  });

  test("a 500 readback is incomplete, not a leak", async () => {
    const report = await stub({ guarded: false, readbackStatus: 500 });
    expect(report.rootCauses).toEqual([]);
    expect(report.incomplete).toEqual([
      { targetId: "doc-delete", variant: "victim-readback", reason: "victim readback returned HTTP 500 without the victim canary or an explicit 404/410" },
    ]);
    expect(exitCodeOf(report)).toBe(3);
  });
});
