// One regression per counterexample from the independent review (C1, H1-H11, M1-M8, L1-L3).
// Each test title starts with its finding id; L2/L3 also live in cli.test.ts and hedateru-quartet.test.ts.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Buffer } from "node:buffer";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, request, type IncomingHttpHeaders } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { setTimeout as sleep } from "node:timers/promises";
import {
  CANARY_PREFIX,
  DEMO_SCHEMA,
  HedateruOracleEngine,
  MAX_HEADER_BYTES,
  MAX_MESSAGE_BYTES,
  OFP_MAX_BYTES,
  canaryToken,
  computeHedateruReproHash,
  createFrameReader,
  discoverProjectSources,
  exitCodeOf,
  findCanary,
  hasUseServerDirective,
  openMemoryDatabase,
  packHedateruOfp,
  parseHedateruConfig,
  parseHedateruOfp,
  resolveSourceHint,
  rootCauseId,
  runMcpServer,
  sameOriginUrl,
  startDemoApp,
  type FrameEvent,
  type HedateruConfig,
  type HedateruOfp,
  type TargetProbeSpec,
  type VerifyReport,
} from "../src/index.ts";
import { ensureBuilt, runCli } from "./helpers.ts";

// ---------- fixtures ----------

type Who = "victim" | "attacker" | "anon";
interface StubRequest {
  readonly method: string;
  readonly path: string;
  readonly who: Who;
  readonly body: string;
  readonly headers: IncomingHttpHeaders;
}
interface StubResponse {
  readonly status: number;
  readonly headers?: Record<string, string>;
  readonly body?: string;
}
interface Stub {
  readonly url: string;
  readonly requests: StubRequest[];
  close(): Promise<void>;
}

const stubs: Stub[] = [];
afterAll(async () => {
  for (const s of stubs) await s.close();
});

/** A loopback server that records every request and answers from `handle`. */
async function stub(handle: (req: StubRequest) => StubResponse): Promise<Stub> {
  const requests: StubRequest[] = [];
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const cookie = req.headers.cookie ?? "";
      const who: Who = cookie.includes("s=victim") ? "victim" : cookie.includes("s=attacker") ? "attacker" : "anon";
      const r = { method: req.method ?? "GET", path: req.url ?? "/", who, body: raw, headers: req.headers };
      requests.push(r);
      const out = handle(r);
      res.writeHead(out.status, out.headers ?? {});
      res.end(out.body ?? "");
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const s: Stub = {
    url: `http://127.0.0.1:${(server.address() as { port: number }).port}`,
    requests,
    close: async () => {
      server.closeAllConnections();
      server.close();
      await once(server, "close").catch(() => undefined);
    },
  };
  stubs.push(s);
  return s;
}

const json = (status: number, payload: unknown, headers: Record<string, string> = {}): StubResponse => ({
  status,
  headers: { "content-type": "application/json", ...headers },
  body: JSON.stringify(payload),
});

const PRINCIPALS: HedateruConfig["principals"] = {
  victim: { id: "victim", role: "victim", tenantId: "t_a", headers: {}, cookies: { s: "victim" } },
  attacker: { id: "attacker", role: "attacker", tenantId: "t_b", headers: {}, cookies: { s: "attacker" } },
  anon: { id: "anon", role: "anon", tenantId: null, headers: {}, cookies: {} },
};
const SEED = { method: "POST", path: "/seed", body: { title: "{canary}" } } as const;
const readTarget = (over: Partial<TargetProbeSpec> = {}): TargetProbeSpec => ({ id: "doc", method: "GET", path: "/doc/{resourceId}", layer: "api-route", seed: SEED, ...over });
const config = (...targets: TargetProbeSpec[]): HedateruConfig => ({ principals: PRINCIPALS, targets });

/**
 * A one-document app. The victim always reads its doc; `others(req, canary)` decides what the
 * attacker and anon get (default: 404).
 */
async function docApp(others: (req: StubRequest, doc: string) => StubResponse = () => json(404, {})) {
  let doc = "";
  return stub((req) => {
    if (req.method === "POST" && req.path === "/seed") {
      doc = JSON.parse(req.body).title;
      return json(201, { id: "r1" });
    }
    if (req.who === "victim") return json(200, { title: doc });
    return others(req, doc);
  });
}

const errorsOf = (raw: unknown) => {
  const parsed = parseHedateruConfig(raw);
  return parsed.ok ? [] : [...parsed.errors];
};

// ---------- C1 ----------

describe("C1: credentials never leave the target origin", () => {
  test("C1: the parser rejects protocol-relative, backslash and control-character paths everywhere", () => {
    for (const bad of ["//evil.example/x", "/\\evil.example/x", "/a\\b", "/doc\u0000x", "/doc\nx", "/doc\u007f"]) {
      expect(errorsOf(config(readTarget({ path: bad })))).toContainEqual(expect.stringContaining("targets[0].path: must be an origin-relative path"));
      expect(errorsOf(config(readTarget({ seed: { ...SEED, path: bad } })))).toContainEqual(expect.stringContaining("targets[0].seed.path: must be an origin-relative path"));
      expect(
        errorsOf(config(readTarget({ method: "PATCH", writePayload: { title: "{canary}" }, verifyPath: bad }))),
      ).toContainEqual(expect.stringContaining("targets[0].verifyPath: must be an origin-relative path"));
    }
  });

  test("C1: sameOriginUrl resolves only on the base origin", () => {
    const origin = "http://127.0.0.1:8080";
    expect(sameOriginUrl(origin, "//evil.example/x")).toBeNull();
    expect(sameOriginUrl(origin, "/\\evil.example/x")).toBeNull();
    expect(sameOriginUrl(origin, "https://evil.example/x")).toBeNull();
    expect(sameOriginUrl(origin, "/ok?x=1")?.href).toBe("http://127.0.0.1:8080/ok?x=1");
  });

  test("C1: a library config with an off-origin path is refused before any request", async () => {
    const evil = await stub(() => json(200, {}));
    const app = await docApp();
    const host = evil.url.replace("http:", "");
    for (const path of [`${host}/x`, `/\\${host.slice(2)}/x`]) {
      await expect(new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget({ path, seed: { ...SEED, path } })) })).rejects.toThrow(TypeError);
    }
    expect(evil.requests).toHaveLength(0);
    expect(app.requests).toHaveLength(0);
  });

  test("C1: redirects are never followed, so cookies never reach another origin", async () => {
    const evil = await stub(() => json(200, {}));
    let doc = "";
    const app = await stub((req) => {
      if (req.path === "/seed") return (doc = JSON.parse(req.body).title), json(201, { id: "r1" });
      if (req.path === "/bounce/r1") return { status: 302, headers: { location: `${evil.url}/steal` } };
      if (req.who === "victim") return json(200, { title: doc });
      return { status: 307, headers: { location: `${evil.url}/steal` } };
    });
    const bounced = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget({ path: "/bounce/{resourceId}" })) });
    expect(bounced.incomplete).toEqual([{ targetId: "doc", variant: "victim-control", reason: "victim could not read its own canary (HTTP 302)" }]);
    const probed = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(probed.rootCauses).toEqual([]);
    expect(evil.requests).toHaveLength(0);
  });
});

// ---------- H1 / H2 ----------

describe("H1/H2: a finding's identity covers its origin and endpoint", () => {
  test("H1: rootCauseId changes with origin, method, path and layer, but not the query string", () => {
    const t = { id: "doc", method: "GET", path: "/doc/{resourceId}", layer: "api-route" } as const;
    const base = rootCauseId("CROSS_TENANT_READ_LEAK", "http://a.test", t);
    expect(rootCauseId("CROSS_TENANT_READ_LEAK", "http://a.test", { ...t, path: "/doc/{resourceId}?x=1" })).toBe(base);
    for (const other of [
      rootCauseId("CROSS_TENANT_READ_LEAK", "http://b.test", t),
      rootCauseId("CROSS_TENANT_READ_LEAK", "http://a.test", { ...t, method: "POST" }),
      rootCauseId("CROSS_TENANT_READ_LEAK", "http://a.test", { ...t, path: "/safe/{resourceId}" }),
      rootCauseId("CROSS_TENANT_READ_LEAK", "http://a.test", { ...t, layer: "storage" }),
      rootCauseId("UNAUTH_READ_LEAK", "http://a.test", t),
    ]) {
      expect(other).not.toBe(base);
    }
  });

  test("H1: pointing the same target id at another endpoint never marks the old leak fixed", async () => {
    let doc = "";
    const app = await stub((req) => {
      if (req.path === "/seed") return (doc = JSON.parse(req.body).title), json(201, { id: "r1" });
      if (req.who === "victim" || req.path.startsWith("/leak/")) return json(200, { title: doc });
      return json(404, {});
    });
    const engine = new HedateruOracleEngine();
    const first = await engine.verify({ baseUrl: app.url, config: config(readTarget({ path: "/leak/{resourceId}" })) });
    const ids = first.rootCauses.map((r) => r.id).sort();
    expect(ids).toHaveLength(2); // cross-tenant (attacker + spoof) and unauthenticated
    const moved = await engine.verify({ baseUrl: app.url, config: config(readTarget({ path: "/safe/{resourceId}" })) });
    expect(moved.rootCauses).toEqual([]);
    expect(moved.delta!.fixed).toEqual([]);
    expect([...moved.delta!.remaining].sort()).toEqual(ids);
  });

  test("H1: a clean run against another origin never marks the old origin's leak fixed", async () => {
    const leaky = await docApp((_req, doc) => json(200, { title: doc }));
    const safe = await docApp();
    const engine = new HedateruOracleEngine();
    const first = await engine.verify({ baseUrl: leaky.url, config: config(readTarget()) });
    const ids = first.rootCauses.map((r) => r.id).sort();
    const other = await engine.verify({ baseUrl: safe.url, config: config(readTarget()) });
    expect(other.rootCauses).toEqual([]);
    expect(other.delta!.fixed).toEqual([]);
    expect([...other.delta!.remaining].sort()).toEqual(ids);
  });

  test("H2: one MCP session keeps a separate delta per origin", async () => {
    let aLeaks = true;
    const a = await docApp((req, doc) => (aLeaks ? json(200, { title: doc }) : json(404, {})));
    const b = await docApp();
    const mcp = mcpClient();
    const verify = async (baseUrl: string) =>
      (await mcp.call("tools/call", { name: "hedateru_verify", arguments: { baseUrl, config: config(readTarget()) } })).result.structuredContent;
    const first = await verify(a.url);
    expect(first.exitCode).toBe(1);
    const onB = await verify(b.url);
    expect(onB.exitCode).toBe(0);
    expect(onB.report.delta).toBeUndefined(); // first run for this origin: nothing to compare
    aLeaks = false;
    const fixed = await verify(`${a.url}/ignored/path`);
    expect([...fixed.report.delta.fixed].sort()).toEqual(first.report.rootCauses.map((r: { id: string }) => r.id).sort());
    await mcp.close();
  });
});

// ---------- H3 ----------

describe("H3: 429 and 5xx on a probe are incomplete, never clean", () => {
  test.each([429, 500, 502, 503])("H3: attacker, spoof and anon answering HTTP %i make the run partial with exit 3", async (status) => {
    const app = await docApp(() => json(status, { error: "busy" }));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(report.rootCauses).toEqual([]);
    expect(report.incomplete.map((g) => [g.variant, g.reason])).toEqual([
      ["attacker", `HTTP ${status}`],
      ["attacker+spoof", `HTTP ${status}`],
      ["anon", `HTTP ${status}`],
    ]);
    expect(report.summary.checksRun).toBe(0);
    expect(exitCodeOf(report)).toBe(3);
  });

  test("H3: a prior leak stays open when the next run is throttled", async () => {
    let mode: "leak" | "throttle" = "leak";
    const app = await docApp((_req, doc) => (mode === "leak" ? json(200, { title: doc }) : json(429, {})));
    const engine = new HedateruOracleEngine();
    const ids = (await engine.verify({ baseUrl: app.url, config: config(readTarget()) })).rootCauses.map((r) => r.id).sort();
    mode = "throttle";
    const throttled = await engine.verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(throttled.delta!.fixed).toEqual([]);
    expect([...throttled.delta!.remaining].sort()).toEqual(ids);
    expect(exitCodeOf(throttled)).toBe(3);
  });

  test("H3: a 500 that carries the victim canary is still a confirmed leak", async () => {
    const app = await docApp((_req, doc) => json(500, { debug: { row: doc } }));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(report.rootCauses.map((r) => r.code).sort()).toEqual(["CROSS_TENANT_READ_LEAK", "UNAUTH_READ_LEAK"]);
    expect(exitCodeOf(report)).toBe(1);
  });

  test("H3: a victim control answering 503 with the canary echoed keeps prior leaks remaining", async () => {
    let brokenControl = false;
    let doc = "";
    const app = await stub((req) => {
      if (req.path === "/seed") return (doc = JSON.parse(req.body).title), json(201, { id: "r1" });
      if (brokenControl) return json(503, { error: doc });
      return json(200, { title: doc });
    });
    const engine = new HedateruOracleEngine();
    const first = await engine.verify({ baseUrl: app.url, config: config(readTarget()) });
    const ids = first.rootCauses.map((r) => r.id).sort();
    expect(ids).toHaveLength(2);
    brokenControl = true;
    const second = await engine.verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(second.partial).toBe(true);
    expect(second.incomplete[0]?.variant).toBe("victim-control");
    expect(second.delta!.fixed).toEqual([]);
    expect([...second.delta!.remaining].sort()).toEqual(ids);
    expect(exitCodeOf(second)).toBe(3);
  });
});

// ---------- H4 / H5 / H6 ----------

describe("H4/H5/H6: the config boundary", () => {
  test("H4: {canary} is refused in read paths, queries, verifyPath, bodies and credentials", () => {
    const write = { method: "PATCH" as const, writePayload: { title: "{canary}" }, verifyPath: "/doc/{resourceId}" };
    const cases: [unknown, string][] = [
      [config(readTarget({ path: "/search/{canary}" })), "targets[0].path: {canary}"],
      [config(readTarget({ path: "/search?q={canary}" })), "targets[0].path: {canary}"],
      [config(readTarget({ ...write, verifyPath: "/doc?q={canary}" })), "targets[0].verifyPath: {canary}"],
      [config(readTarget({ method: "POST", body: { q: "{canary}" } })), "targets[0].body: {canary}"],
      [{ ...config(readTarget()), principals: { ...PRINCIPALS, attacker: { ...PRINCIPALS.attacker, headers: { "x-echo": "{canary}" } } } }, "principals.attacker.headers: {canary}"],
      [{ ...config(readTarget()), principals: { ...PRINCIPALS, victim: { ...PRINCIPALS.victim, cookies: { s: "victim", q: "{canary}" } } } }, "principals.victim.cookies: {canary}"],
    ];
    for (const [raw, error] of cases) expect(errorsOf(raw)).toContainEqual(expect.stringContaining(error));
    // Allowed where the victim plants it, and where the attacker writes it.
    expect(errorsOf(config(readTarget({ seed: { method: "PUT", path: "/seed/{canary}", body: { t: "{canary}" } } })))).toEqual([]);
    expect(errorsOf(config(readTarget(write)))).toEqual([]);
  });

  test("H5: victim and attacker must not share the same credentials", () => {
    const same = { ...PRINCIPALS.attacker, headers: { Authorization: "Bearer x" }, cookies: {} };
    const raw = { principals: { ...PRINCIPALS, victim: { ...PRINCIPALS.victim, headers: { authorization: "Bearer x" }, cookies: {} }, attacker: same }, targets: [readTarget()] };
    expect(errorsOf(raw)).toContain("principals: victim and attacker must use different credentials");
    // The same request on the wire: a Cookie header on one side, a cookies map on the other.
    const wire = {
      principals: {
        ...PRINCIPALS,
        victim: { ...PRINCIPALS.victim, headers: { Cookie: "b=2; s=x" }, cookies: {} },
        attacker: { ...PRINCIPALS.attacker, headers: {}, cookies: { s: "x", b: "2" } },
      },
      targets: [readTarget()],
    };
    expect(errorsOf(wire)).toContain("principals: victim and attacker must use different credentials");
    expect(errorsOf(config(readTarget()))).toEqual([]);
  });

  test("H6: a POST/PUT/PATCH write needs {canary} in writePayload; DELETE must be a write probe", () => {
    for (const method of ["POST", "PUT", "PATCH"] as const) {
      for (const writePayload of [{ title: "fixed" }, { "{canary}": "key only, never filled" }]) {
        expect(errorsOf(config(readTarget({ method, writePayload, verifyPath: "/doc/{resourceId}" })))).toContain("targets[0].writePayload: must contain {canary} in a string value");
      }
    }
    expect(errorsOf(config(readTarget({ method: "DELETE" })))).toContain("targets[0]: a DELETE probe needs writePayload and verifyPath");
    expect(errorsOf(config(readTarget({ method: "DELETE", layer: "cache" })))).toContain("targets[0]: a DELETE probe needs writePayload and verifyPath");
    expect(errorsOf(config(readTarget({ method: "DELETE", writePayload: {}, verifyPath: "/doc/{resourceId}" })))).toEqual([]);
  });

  test("H6: the engine never sends a victim DELETE as a read control, even from a library caller", async () => {
    const app = await docApp();
    await expect(new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget({ method: "DELETE" })) })).rejects.toThrow("DELETE probe");
    expect(app.requests).toHaveLength(0);
  });

  test("H4: a seed id carrying the victim canary is marked incomplete so {resourceId} echoes cannot false-positive", async () => {
    let doc = "";
    const app = await stub((req) => {
      if (req.path === "/seed") return (doc = JSON.parse(req.body).title), json(201, { id: doc });
      if (req.who === "victim") return json(200, { title: doc });
      return json(403, { error: `denied for ${req.path}` });
    });
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(report.rootCauses).toEqual([]);
    expect(report.incomplete).toEqual([{ targetId: "doc", variant: "victim-seed", reason: "seed resource id contains a canary" }]);
    expect(exitCodeOf(report)).toBe(3);
    expect(app.requests).toHaveLength(1); // stopped right after seed
  });

  test("H5: Content-Type does not distinguish identical credentials, and anon cannot hold credentials", () => {
    const withCt = {
      principals: {
        ...PRINCIPALS,
        victim: { ...PRINCIPALS.victim, headers: { "Content-Type": "application/json" } },
      },
      targets: [readTarget({ method: "POST" })],
    };
    const sameCookieWithCt = {
      principals: {
        ...withCt.principals,
        attacker: { ...PRINCIPALS.attacker, cookies: { s: "victim" } },
      },
      targets: [readTarget({ method: "POST" })],
    };
    expect(errorsOf(sameCookieWithCt)).toContain("principals: victim and attacker must use different credentials");

    const onlyContentType = {
      principals: {
        ...PRINCIPALS,
        attacker: { id: "attacker", role: "attacker", tenantId: "t_b", headers: { "Content-Type": "application/json" }, cookies: {} },
      },
      targets: [readTarget()],
    };
    expect(errorsOf(onlyContentType)).toContain("principals.attacker: needs headers or cookies that authenticate it");

    for (const anonBad of [
      { id: "anon", role: "anon", tenantId: null, headers: {}, cookies: { s: "victim" } },
      { id: "anon", role: "anon", tenantId: null, headers: { Authorization: "Bearer victim" }, cookies: {} },
      { id: "anon", role: "anon", tenantId: null, headers: { Authorization: "   " }, cookies: {} },
      { id: "anon", role: "anon", tenantId: null, headers: { "X-Custom-Auth": "victim" }, cookies: {} },
    ]) {
      expect(errorsOf({ principals: { ...PRINCIPALS, anon: anonBad }, targets: [readTarget()] })).toContain(
        "principals.anon: anonymous principal cannot send cookies or credential headers",
      );
    }

    for (const extra of [
      { DNT: "1" },
      { Priority: "u=1" },
      { "Save-Data": "on" },
      { "x-api-key": "other" },
    ]) {
      const sameCookie = {
        principals: {
          ...PRINCIPALS,
          attacker: { ...PRINCIPALS.attacker, headers: extra, cookies: { s: "victim" } },
        },
        targets: [readTarget()],
      };
      expect(errorsOf(sameCookie)).toContain("principals: victim and attacker must use different credentials");
    }

    const supabaseSharedKey = {
      principals: {
        victim: { id: "victim", role: "victim", tenantId: "t_a", headers: { apikey: "public-anon-key", Authorization: "Bearer tok-a" }, cookies: {} },
        attacker: { id: "attacker", role: "attacker", tenantId: "t_b", headers: { apikey: "public-anon-key", Authorization: "Bearer tok-b" }, cookies: {} },
        anon: PRINCIPALS.anon,
      },
      targets: [readTarget()],
    };
    expect(errorsOf(supabaseSharedKey)).toEqual([]);
  });
});

// ---------- H7 ----------

describe("H7: a write readback must show positive evidence", () => {
  async function writeApp(handle: (req: StubRequest, state: { doc: string }) => StubResponse | undefined) {
    const state = { doc: "" };
    return stub((req) => {
      if (req.path === "/seed") return (state.doc = JSON.parse(req.body).title), json(201, { id: "r1" });
      return handle(req, state) ?? json(200, { title: state.doc });
    });
  }
  const deleteTarget = readTarget({ id: "del", method: "DELETE", writePayload: {}, verifyPath: "/doc/{resourceId}" });
  const patchTarget = readTarget({ id: "patch", method: "PATCH", writePayload: { title: "{canary}" }, verifyPath: "/doc/{resourceId}" });

  test("H7: a refused DELETE followed by an empty 200 readback is incomplete, not a delete leak", async () => {
    let attacked = false;
    const app = await writeApp((req) => {
      if (req.method === "DELETE") return (attacked = true), json(403, { error: "forbidden" });
      if (attacked) return json(200, {});
    });
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(deleteTarget) });
    expect(report.rootCauses).toEqual([]);
    expect(report.incomplete[0]!.variant).toBe("victim-readback");
    expect(exitCodeOf(report)).toBe(3);
    expect(app.requests.filter((r) => r.method === "DELETE").map((r) => r.who)).toEqual(["attacker"]);
  });

  test("H7: a DELETE leak needs an explicit 404/410 readback", async () => {
    for (const status of [404, 410]) {
      let gone = false;
      const app = await writeApp((req) => {
        if (req.method === "DELETE") return (gone = true), { status: 204 };
        if (gone) return json(status, {});
      });
      const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(deleteTarget) });
      expect(report.rootCauses.map((r) => [r.code, r.witness.match.location])).toEqual([["CROSS_TENANT_WRITE_LEAK", "absent"]]);
    }
  });

  test("H7: a PATCH readback with neither canary is incomplete, not clean", async () => {
    let attacked = false;
    const app = await writeApp((req) => {
      if (req.method === "PATCH") return (attacked = true), json(200, { ok: true });
      if (attacked) return json(200, { title: null });
    });
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(patchTarget) });
    expect(report.rootCauses).toEqual([]);
    expect(report.incomplete).toEqual([{ targetId: "patch", variant: "victim-readback", reason: "victim readback shows neither the victim nor the attacker canary" }]);
    expect(exitCodeOf(report)).toBe(3);
  });

  test("H7: a PATCH the server failed (5xx) with the victim's data intact is incomplete, not clean", async () => {
    const app = await writeApp((req) => (req.method === "PATCH" ? json(500, {}) : undefined));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(patchTarget) });
    expect(report.incomplete.map((g) => g.reason)).toEqual(["attacker request returned HTTP 500"]);
    expect(exitCodeOf(report)).toBe(3);
  });

  test("H7: a PATCH denied with the victim's data intact is clean", async () => {
    const app = await writeApp((req) => (req.method === "PATCH" ? json(404, {}) : undefined));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(patchTarget) });
    expect(report.partial).toBe(false);
    expect(exitCodeOf(report)).toBe(0);
  });

  test("H7: a 404 readback after a refused DELETE that still carries the victim canary is never a delete leak", async () => {
    for (const controlStatus of [200, 404]) {
      let attacked = false;
      let doc = "";
      const app = await stub((req) => {
        if (req.path === "/seed") return (doc = JSON.parse(req.body).title), json(201, { id: "r1" });
        if (req.method === "DELETE") return (attacked = true), json(403, { error: "forbidden" });
        return attacked ? json(404, { stillHere: doc }) : json(controlStatus, { title: doc });
      });
      const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(deleteTarget) });
      expect(report.rootCauses).toEqual([]);
      expect(report.partial).toBe(true);
      expect(exitCodeOf(report)).toBe(3);
    }
  });
});

// ---------- H8 / H9 ----------

describe("H8/H9: matching decodes JSON, and witnesses stay redacted", () => {
  const c = canaryToken("seed", "t_a", "doc");
  const escaped = (payload: unknown) => JSON.stringify(payload).replace(c, `\\u0068${c.slice(1)}`);

  test("H8: a Unicode-escaped canary inside JSON is found", () => {
    const body = escaped({ a: { b: c } });
    expect(body).not.toContain(c);
    expect(findCanary(c, { body, headers: {} })).toEqual({ location: "json-value", depth: 2 });
    expect(findCanary(c, { body: escaped({ [c]: 1 }), headers: {} })).toEqual({ location: "json-key", depth: 1 });
  });

  test("H8: an escaped leak in a live response is a confirmed leak", async () => {
    const app = await docApp((req, doc) => ({ status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ row: doc }).replace("hdtr", "\\u0068dtr") }));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(report.rootCauses.map((r) => r.code).sort()).toEqual(["CROSS_TENANT_READ_LEAK", "UNAUTH_READ_LEAK"]);
  });

  test("H9: reports drop query strings, dynamic keys and raw Content-Type, Cache-Control and Vary text", async () => {
    const app = await docApp((_req, doc) =>
      json(
        200,
        { sk_live_SECRETKEY: { "owner@secret.invalid": doc } },
        { "content-type": "application/json; boundary=SECRETBOUNDARY", "cache-control": 'public, s-maxage=60, ext="SECRETCC"', vary: "Cookie, X-SECRETVARY" },
      ),
    );
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget({ path: "/doc/{resourceId}?token=SECRETQUERY" })) });
    expect(app.requests.some((r) => r.path.includes("token=SECRETQUERY"))).toBe(true); // the query is still sent
    const cause = report.rootCauses[0]!;
    expect(cause.target.path).toBe("/doc/{resourceId}");
    expect(cause.witness.request.pathTemplate).toBe("/doc/{resourceId}");
    expect(cause.witness.match).toEqual({ location: "json-value", depth: 2 });
    expect(cause.witness.response).toEqual({ status: 200, mediaType: "application/json", sharedCacheable: true, varyIncludesCookieOrAuth: true });
    const text = JSON.stringify(report).toLowerCase();
    for (const secret of ["secretquery", "secretkey", "secret.invalid", "secretboundary", "secretcc", "secretvary", CANARY_PREFIX]) {
      expect(text).not.toContain(secret);
    }
  });

  test("H9: a header match reports a role, never the header name or value", async () => {
    const app = await docApp((_req, doc) => ({ status: 200, headers: { "x-trace-secrethdr": doc }, body: "" }));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(report.rootCauses[0]!.witness.match).toEqual({ location: "header", depth: null, headerRole: "other" });
    expect(JSON.stringify(report)).not.toContain("secrethdr");
    expect(JSON.stringify(report)).not.toContain(CANARY_PREFIX);
  });

  test("H9: non-allowlisted Content-Type subtypes never leak a canary or secret into mediaType", async () => {
    const app = await docApp((_req, doc) => ({ status: 200, headers: { "content-type": `application/${doc}; x=secret` }, body: doc }));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget()) });
    expect(report.rootCauses[0]!.witness.response.mediaType).toBe("other");
    expect(JSON.stringify(report)).not.toContain(CANARY_PREFIX);
    expect(JSON.stringify(report).toLowerCase()).not.toContain("secret");
  });

  test("N2: findCanary traverses deeply nested JSON without throwing RangeError", () => {
    const cleanDeep = `${"[".repeat(10000)}"ok"${"]".repeat(10000)}`;
    expect(cleanDeep.length).toBe(20004);
    expect(findCanary(c, { body: cleanDeep, headers: {} })).toBeNull();

    const leakyDeep = `${"[".repeat(9999)}${JSON.stringify(c)}${"]".repeat(9999)}`;
    expect(findCanary(c, { body: leakyDeep, headers: {} })).toEqual({ location: "json-value", depth: 9999 });
  });
});

// ---------- H10 / M2 / M3 ----------

describe("H10/M2/M3: source discovery", () => {
  let root: string;
  let outside: string;
  const write = (base: string, rel: string, text: string) => {
    mkdirSync(dirname(join(base, rel)), { recursive: true });
    writeFileSync(join(base, rel), text);
  };
  beforeAll(() => {
    root = mkdtempSync(join(tmpdir(), "hedateru-h10-"));
    outside = mkdtempSync(join(tmpdir(), "hedateru-outside-"));
    write(root, "lib/redos.ts", `${"/**/".repeat(64)}x`);
    write(root, "app/api/documents/[id]/route.ts", "export async function GET() {\n  return null;\n}\n");
    write(root, "app/api/documents/export/route.ts", "export async function GET() {\n  return exportAll();\n}\n");
    write(
      root,
      "app/api/items/[id]/route.ts",
      [
        "export async function GET(req: Request) {",
        "  const admin = createAdminClient();",
        "  return admin.from(\"items\").select(\"*\").eq(\"tenant_id\", t);",
        "}",
        "",
        "export async function PATCH(req: Request) {",
        "  return Response.json(await db.query(\"UPDATE items SET title = $1 WHERE id = $2\", [title, id]));",
        "}",
        "",
        "export async function DELETE(req: Request) {",
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/helper-after/route.ts",
      [
        "export async function GET(_req: Request, { params }: { params: { id: string } }) {",
        "  return Response.json({ ok: Boolean(params.id) });",
        "}",
        "function unusedHelper() {",
        "  return createAdminClient();",
        "}",
        "export const POST = withAuth(async () => {",
        "  return Response.json({ ok: true });",
        "})",
        "function trailingHelper() {",
        "  return createAdminClient();",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/multiline-ret/route.ts",
      [
        "export async function GET(",
        "  _req: Request,",
        "  { params }: { params: { id: string } }",
        "): Promise<",
        "  Response",
        "> {",
        "  return createAdminClient();",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/promise-obj/route.ts",
      [
        "export async function GET(_req: Request): Promise<{ ok: boolean }> {",
        "  if (false) return Response.json({ ok: false });",
        "  if (false) return Response.json({ ok: false });",
        "  if (false) return Response.json({ ok: false });",
        "  return createAdminClient();",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/promise-multiline/route.ts",
      [
        "export async function GET(_req: Request): Promise<",
        "  { ok: boolean }",
        "> {",
        "  const a = 1;",
        "  const b = 2;",
        "  const c = 3;",
        "  return createAdminClient();",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/wrapper-arrow/route.ts",
      [
        "export const GET = withAuth(async () => Response.json(1))",
        "function unusedHelper() {",
        "  return createAdminClient();",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/wrapper-ident/route.ts",
      [
        "export const GET = withAuth(handle)",
        "function unusedHelper() {",
        "  return createAdminClient();",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/trailing-comment/route.ts",
      [
        "export async function GET() {",
        "  return Response.json({ ok: true });",
        "} // done",
        "function afterFn() {",
        "  return createAdminClient();",
        "}",
        "export const POST = async () => {",
        "  return Response.json({ ok: true });",
        "} // done",
        "function afterConst() {",
        "  return createAdminClient();",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/non-null-wrapper/route.ts",
      [
        "export const GET = withAuth(async () => {",
        "  return Response.json(1)",
        "})!",
        "function helper() { return createAdminClient() }",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/fn-expr-brace/route.ts",
      [
        "export const GET = async function ()",
        "{",
        "  return Response.json(createAdminClient())",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/fn-expr-ret/route.ts",
      [
        "export const GET = async function (): Promise<{ ok: boolean }>",
        "{",
        "  return Response.json(createAdminClient())",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/arrow-comment/route.ts",
      [
        "export const GET = async () =>",
        "  // load current data",
        "  Response.json(createAdminClient())",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/arrow-block-comment/route.ts",
      [
        "export const GET = async () =>",
        "  /* load",
        "     data */",
        "  Response.json(createAdminClient())",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/cast-generic/route.ts",
      [
        "export const GET = handle as Promise<Response>",
        "function helper() { return createAdminClient() }",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/prop-function-call/route.ts",
      [
        "export const GET = routes.function(handle)",
        "function helper() { return createAdminClient() }",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/prop-function-ref/route.ts",
      [
        "export const GET = routes.function",
        "function helper() { return createAdminClient() }",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/gt-nospace/route.ts",
      [
        "export const GET = async () => count>",
        "  0 ? Response.json(createAdminClient()) : Response.json(null)",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/double-bang/route.ts",
      [
        "export const GET = async () => !!",
        "  createAdminClient() ? Response.json(1) : Response.json(null)",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/non-null-space/route.ts",
      [
        "export const GET = withAuth(handle) !",
        "function helper() { return createAdminClient() }",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/non-null-comment/route.ts",
      [
        "export const GET = withAuth(handle)/* ok */!",
        "function helper() { return createAdminClient() }",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/arrow-multiline-ret/route.ts",
      [
        "export const GET = async (): Promise<",
        "  { ok: boolean }",
        "> => {",
        "  return Response.json(createAdminClient())",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/destructured-obj/route.ts",
      [
        "export const { GET, POST } = {",
        "  GET: async () => Response.json(createAdminClient()),",
        "  POST: async () => Response.json(1)",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/destructured-rev/route.ts",
      [
        "export const { GET, POST } = {",
        "  GET: async () => Response.json(1),",
        "  POST: async () => Response.json(createAdminClient())",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/destructured-alias/route.ts",
      [
        "export const { getHandler: GET, POST } = ({",
        "  getHandler: () => createAdminClient(),",
        "  POST: () => Response.json(1)",
        "} as const)",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/destructured-call/route.ts",
      [
        "export const { GET, POST } = makeHandlers({",
        "  GET: () => createAdminClient(),",
        "  POST: () => Response.json(1)",
        "})",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/destructured-touching/route.ts",
      [
        "export const { GET, POST } = {",
        "  GET: () => {",
        "    return 1",
        "  }, POST: () => createAdminClient()",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/export-touching/route.ts",
      [
        "export const GET = () => {",
        "  return 1",
        "}; export const POST = () => createAdminClient();",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/computed-override/route.ts",
      [
        'const key: string = "GET"',
        "export const { GET, POST } = {",
        "  GET: () => 1,",
        "  POST: () => 2,",
        "  [key]: () => createAdminClient()",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/computed-static/route.ts",
      [
        "export const { GET, POST } = {",
        '  ["GET"]: () => createAdminClient(),',
        "  POST: () => 2",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/computed-before/route.ts",
      [
        'const key: string = "OTHER"',
        "export const { GET, POST } = {",
        "  GET: () => 1,",
        "  [key]: () => createAdminClient(),",
        "  POST: () => createAdminClient()",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/getter-computed-setter/route.ts",
      [
        "export const { GET, POST } = {",
        "  get GET() {",
        "    return () => createAdminClient()",
        "  },",
        '  set ["GET"](_fn: () => number) {},',
        "  POST: () => 2",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/getter-plain-setter/route.ts",
      [
        "export const { GET, POST } = {",
        "  get GET() {",
        "    return () => createAdminClient()",
        "  },",
        "  set GET(_fn: () => number) {},",
        "  POST: () => 2",
        "}",
      ].join("\n"),
    );
    write(
      root,
      "app/api/ts-shapes/data-then-setter/route.ts",
      [
        "export const { GET, POST } = {",
        "  GET: () => createAdminClient(),",
        "  set GET(_fn: () => unknown) {},",
        "  POST: () => 2",
        "}",
      ].join("\n"),
    );
    write(outside, "secret/route.ts", '"use server";\nexport const leak = "service_role";\n');
    mkdirSync(join(root, "app/api/linked"), { recursive: true });
    symlinkSync(join(outside, "secret/route.ts"), join(root, "app/api/linked/route.ts"));
    symlinkSync(join(outside, "secret"), join(root, "app/api/linkdir"));
    write(root, "app/api/huge/route.ts", `export async function GET() {}\n// ${"x".repeat(300 * 1024)}\n`);
  });
  afterAll(() => {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  test("H10: the use-server check is linear on a pathological comment prologue", () => {
    const text = `${"/**/".repeat(20000)}x`;
    const started = performance.now();
    expect(hasUseServerDirective(text)).toBe(false);
    expect(discoverProjectSources(root).map((s) => s.file)).not.toContain("lib/redos.ts");
    expect(performance.now() - started).toBeLessThan(1000);
  });

  test("H10: the directive prologue is read correctly", () => {
    expect(hasUseServerDirective('// c\n/* d */\n"use strict";\n\'use server\';\nexport {}')).toBe(true);
    expect(hasUseServerDirective('\uFEFF"use server"')).toBe(true);
    expect(hasUseServerDirective('"use client";\nexport {}')).toBe(false);
    expect(hasUseServerDirective('const x = 1;\n"use server"')).toBe(false);
    expect(hasUseServerDirective("/* never closed")).toBe(false);
  });

  test("H10: symlinks out of the root and oversized files are never read", () => {
    const files = discoverProjectSources(root).map((s) => s.file);
    expect(files).not.toContain("app/api/linked/route.ts");
    expect(files.some((f) => f.startsWith("app/api/linkdir"))).toBe(false);
    expect(files).not.toContain("app/api/huge/route.ts");
  });

  test("M2: an exact static route outranks a [param] route", () => {
    const sources = discoverProjectSources(root);
    expect(resolveSourceHint(sources, { id: "export", method: "GET", path: "/api/documents/export" })).toBe("app/api/documents/export/route.ts:1");
    expect(resolveSourceHint(sources, { id: "doc", method: "GET", path: "/api/documents/{resourceId}" })).toBe("app/api/documents/[id]/route.ts:1");
  });

  test("M3: a hint comes from the exact method's block, never an earlier export", () => {
    const sources = discoverProjectSources(root);
    expect(resolveSourceHint(sources, { id: "i", method: "GET", path: "/api/items/{resourceId}" })).toBe("app/api/items/[id]/route.ts:2");
    expect(resolveSourceHint(sources, { id: "i", method: "PATCH", path: "/api/items/{resourceId}" })).toBe("app/api/items/[id]/route.ts:7");
    expect(resolveSourceHint(sources, { id: "i", method: "DELETE", path: "/api/items/{resourceId}" })).toBe("app/api/items/[id]/route.ts:10");
    expect(resolveSourceHint(sources, { id: "i", method: "PUT", path: "/api/items/{resourceId}" })).toBeNull();
    expect(resolveSourceHint(sources, { id: "h", method: "GET", path: "/api/helper-after" })).toBe("app/api/helper-after/route.ts:1");
    expect(resolveSourceHint(sources, { id: "h", method: "POST", path: "/api/helper-after" })).toBe("app/api/helper-after/route.ts:7");
    expect(resolveSourceHint(sources, { id: "m", method: "GET", path: "/api/multiline-ret" })).toBe("app/api/multiline-ret/route.ts:7");
    expect(resolveSourceHint(sources, { id: "t1", method: "GET", path: "/api/ts-shapes/promise-obj" })).toBe("app/api/ts-shapes/promise-obj/route.ts:5");
    expect(resolveSourceHint(sources, { id: "t2", method: "GET", path: "/api/ts-shapes/promise-multiline" })).toBe("app/api/ts-shapes/promise-multiline/route.ts:7");
    expect(resolveSourceHint(sources, { id: "t3", method: "GET", path: "/api/ts-shapes/wrapper-arrow" })).toBe("app/api/ts-shapes/wrapper-arrow/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t4", method: "GET", path: "/api/ts-shapes/wrapper-ident" })).toBe("app/api/ts-shapes/wrapper-ident/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t5", method: "GET", path: "/api/ts-shapes/trailing-comment" })).toBe("app/api/ts-shapes/trailing-comment/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t6", method: "POST", path: "/api/ts-shapes/trailing-comment" })).toBe("app/api/ts-shapes/trailing-comment/route.ts:7");
    expect(resolveSourceHint(sources, { id: "t7", method: "GET", path: "/api/ts-shapes/non-null-wrapper" })).toBe("app/api/ts-shapes/non-null-wrapper/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t8", method: "GET", path: "/api/ts-shapes/fn-expr-brace" })).toBe("app/api/ts-shapes/fn-expr-brace/route.ts:3");
    expect(resolveSourceHint(sources, { id: "t9", method: "GET", path: "/api/ts-shapes/fn-expr-ret" })).toBe("app/api/ts-shapes/fn-expr-ret/route.ts:3");
    expect(resolveSourceHint(sources, { id: "t10", method: "GET", path: "/api/ts-shapes/arrow-comment" })).toBe("app/api/ts-shapes/arrow-comment/route.ts:3");
    expect(resolveSourceHint(sources, { id: "t11", method: "GET", path: "/api/ts-shapes/arrow-block-comment" })).toBe("app/api/ts-shapes/arrow-block-comment/route.ts:4");
    expect(resolveSourceHint(sources, { id: "t12", method: "GET", path: "/api/ts-shapes/cast-generic" })).toBe("app/api/ts-shapes/cast-generic/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t13", method: "GET", path: "/api/ts-shapes/prop-function-call" })).toBe("app/api/ts-shapes/prop-function-call/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t14", method: "GET", path: "/api/ts-shapes/prop-function-ref" })).toBe("app/api/ts-shapes/prop-function-ref/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t15", method: "GET", path: "/api/ts-shapes/gt-nospace" })).toBe("app/api/ts-shapes/gt-nospace/route.ts:2");
    expect(resolveSourceHint(sources, { id: "t16", method: "GET", path: "/api/ts-shapes/double-bang" })).toBe("app/api/ts-shapes/double-bang/route.ts:2");
    expect(resolveSourceHint(sources, { id: "t17", method: "GET", path: "/api/ts-shapes/non-null-space" })).toBe("app/api/ts-shapes/non-null-space/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t18", method: "GET", path: "/api/ts-shapes/non-null-comment" })).toBe("app/api/ts-shapes/non-null-comment/route.ts:1");
    expect(resolveSourceHint(sources, { id: "t19", method: "GET", path: "/api/ts-shapes/arrow-multiline-ret" })).toBe("app/api/ts-shapes/arrow-multiline-ret/route.ts:4");
    expect(resolveSourceHint(sources, { id: "d1g", method: "GET", path: "/api/ts-shapes/destructured-obj" })).toBe("app/api/ts-shapes/destructured-obj/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d1p", method: "POST", path: "/api/ts-shapes/destructured-obj" })).toBe("app/api/ts-shapes/destructured-obj/route.ts:3");
    expect(resolveSourceHint(sources, { id: "d2g", method: "GET", path: "/api/ts-shapes/destructured-rev" })).toBe("app/api/ts-shapes/destructured-rev/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d2p", method: "POST", path: "/api/ts-shapes/destructured-rev" })).toBe("app/api/ts-shapes/destructured-rev/route.ts:3");
    expect(resolveSourceHint(sources, { id: "d3g", method: "GET", path: "/api/ts-shapes/destructured-alias" })).toBe("app/api/ts-shapes/destructured-alias/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d3p", method: "POST", path: "/api/ts-shapes/destructured-alias" })).toBe("app/api/ts-shapes/destructured-alias/route.ts:3");
    expect(resolveSourceHint(sources, { id: "d4p", method: "POST", path: "/api/ts-shapes/destructured-call" })).toBe("app/api/ts-shapes/destructured-call/route.ts:1");
    expect(resolveSourceHint(sources, { id: "d5g", method: "GET", path: "/api/ts-shapes/destructured-touching" })).toBe("app/api/ts-shapes/destructured-touching/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d5p", method: "POST", path: "/api/ts-shapes/destructured-touching" })).toBe("app/api/ts-shapes/destructured-touching/route.ts:4");
    expect(resolveSourceHint(sources, { id: "d6g", method: "GET", path: "/api/ts-shapes/export-touching" })).toBe("app/api/ts-shapes/export-touching/route.ts:1");
    expect(resolveSourceHint(sources, { id: "d6p", method: "POST", path: "/api/ts-shapes/export-touching" })).toBe("app/api/ts-shapes/export-touching/route.ts:3");
    expect(resolveSourceHint(sources, { id: "d7g", method: "GET", path: "/api/ts-shapes/computed-override" })).toBe("app/api/ts-shapes/computed-override/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d7p", method: "POST", path: "/api/ts-shapes/computed-override" })).toBe("app/api/ts-shapes/computed-override/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d8g", method: "GET", path: "/api/ts-shapes/computed-static" })).toBe("app/api/ts-shapes/computed-static/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d8p", method: "POST", path: "/api/ts-shapes/computed-static" })).toBe("app/api/ts-shapes/computed-static/route.ts:3");
    expect(resolveSourceHint(sources, { id: "d9g", method: "GET", path: "/api/ts-shapes/computed-before" })).toBe("app/api/ts-shapes/computed-before/route.ts:2");
    expect(resolveSourceHint(sources, { id: "d9p", method: "POST", path: "/api/ts-shapes/computed-before" })).toBe("app/api/ts-shapes/computed-before/route.ts:5");
    expect(resolveSourceHint(sources, { id: "d10g", method: "GET", path: "/api/ts-shapes/getter-computed-setter" })).toBe("app/api/ts-shapes/getter-computed-setter/route.ts:3");
    expect(resolveSourceHint(sources, { id: "d10p", method: "POST", path: "/api/ts-shapes/getter-computed-setter" })).toBe("app/api/ts-shapes/getter-computed-setter/route.ts:6");
    expect(resolveSourceHint(sources, { id: "d11g", method: "GET", path: "/api/ts-shapes/getter-plain-setter" })).toBe("app/api/ts-shapes/getter-plain-setter/route.ts:3");
    expect(resolveSourceHint(sources, { id: "d11p", method: "POST", path: "/api/ts-shapes/getter-plain-setter" })).toBe("app/api/ts-shapes/getter-plain-setter/route.ts:6");
    expect(resolveSourceHint(sources, { id: "d12g", method: "GET", path: "/api/ts-shapes/data-then-setter" })).toBe("app/api/ts-shapes/data-then-setter/route.ts:1");
    expect(resolveSourceHint(sources, { id: "d12p", method: "POST", path: "/api/ts-shapes/data-then-setter" })).toBe("app/api/ts-shapes/data-then-setter/route.ts:4");
  });

  test("H10/M3: a deeply nested file that overflows ts.createSourceFile is skipped cleanly in discover and live CLI verify", async () => {
    ensureBuilt();
    const mixed = mkdtempSync(join(tmpdir(), "hedateru-nested-"));
    const demo = await startDemoApp("faulty");
    try {
      write(mixed, "app/api/nested-boom/route.ts", `export const GET = () => ${"(".repeat(5000)}1${")".repeat(5000)};\n`);
      write(mixed, "app/api/actions/get-doc/route.ts", "export async function POST() {\n  const admin = createAdminClient();\n  return Response.json(admin);\n}\n");
      const discovered = discoverProjectSources(mixed);
      expect(discovered.some((s) => s.file === "app/api/nested-boom/route.ts")).toBe(true);
      expect(resolveSourceHint(discovered, { id: "get-doc", method: "POST", path: "/api/actions/get-doc" })).toBe("app/api/actions/get-doc/route.ts:2");

      const cfgPath = join(mixed, "config.json");
      writeFileSync(cfgPath, JSON.stringify(demo.config()));
      const res = await runCli(["verify", demo.baseUrl, "--config", cfgPath, "--source", mixed]);
      expect(res.code).toBe(1);
      const report = JSON.parse(res.stdout) as VerifyReport;
      expect(report.summary.errorCount).toBe(7);
      const getDoc = report.rootCauses.find((r) => r.target.id === "get-doc");
      expect(getDoc?.sourceHint).toBe("app/api/actions/get-doc/route.ts:2");
    } finally {
      await demo.close();
      rmSync(mixed, { recursive: true, force: true });
    }
  });
});

// ---------- H11 / L2 (MCP) ----------

function mcpClient() {
  const input = new PassThrough();
  const output = new PassThrough();
  let buffer = "";
  const waiters = new Map<number, (m: Record<string, any>) => void>();
  output.on("data", (chunk) => {
    buffer += chunk;
    let newline: number;
    while ((newline = buffer.indexOf("\n")) >= 0) {
      const message = JSON.parse(buffer.slice(0, newline));
      buffer = buffer.slice(newline + 1);
      waiters.get(message.id)?.(message);
    }
  });
  const done = runMcpServer(input, output);
  let id = 0;
  return {
    call(method: string, params?: unknown): Promise<Record<string, any>> {
      const i = ++id;
      return new Promise((resolve) => {
        waiters.set(i, resolve);
        input.write(`${JSON.stringify({ jsonrpc: "2.0", id: i, method, params })}\n`);
      });
    },
    async close() {
      input.end();
      await done;
    },
  };
}

/** Feed raw chunks to an in-process server, end stdin, and return every reply in order. */
async function exchange(...chunks: (string | Buffer)[]): Promise<Record<string, any>[]> {
  const input = new PassThrough();
  const output = new PassThrough();
  let out = "";
  output.on("data", (c) => (out += c));
  const done = runMcpServer(input, output);
  for (const c of chunks) input.write(c);
  input.end();
  await done;
  const replies: Record<string, any>[] = [];
  let rest = out;
  while (rest.length) {
    const framed = /^Content-Length: (\d+)\r\n\r\n/.exec(rest);
    if (framed) {
      const start = framed[0].length;
      replies.push(JSON.parse(rest.slice(start, start + Number(framed[1]))));
      rest = rest.slice(start + Number(framed[1]));
    } else {
      const newline = rest.indexOf("\n");
      replies.push(JSON.parse(rest.slice(0, newline)));
      rest = rest.slice(newline + 1);
    }
  }
  return replies;
}

const frame = (message: unknown) => {
  const body = JSON.stringify(message);
  return `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`;
};
const ping = (id: number) => ({ jsonrpc: "2.0", id, method: "ping" });

describe("H11: MCP framing is bounded and recovers", () => {
  test.each([
    ["negative", "Content-Length: -5\r\n\r\n{}"],
    ["non-numeric", "Content-Length: abc\r\n\r\n"],
    ["duplicate", "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}"],
    ["oversized", `Content-Length: ${MAX_MESSAGE_BYTES + 1}\r\n\r\n${"x".repeat(1000)}`],
    ["absurd", "Content-Length: 99999999999\r\n\r\n"],
    ["unterminated header", `Content-Length: 5${" ".repeat(MAX_HEADER_BYTES + 10)}`],
  ])("H11: a %s Content-Length gets -32700, and the next frame is still answered", async (_name, bad) => {
    const replies = await exchange(bad, frame(ping(7)));
    expect(replies).toEqual([
      { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
      { jsonrpc: "2.0", id: 7, result: {} },
    ]);
  });

  test.each([
    ["oversized", `Content-Length: ${MAX_MESSAGE_BYTES + 1}\r\n\r\n`],
    ["negative", "Content-Length: -5\r\n\r\n"],
  ])("H11: a %s frame whose body holds a false header still lets the real next frame through", async (_name, bad) => {
    const replies = await exchange(`${bad}{"note":"Content-Length: 5"}`, frame(ping(7)));
    expect(replies.map((r) => r.error?.code ?? r.id)).toEqual([-32700, 7]);
  });

  test("H11: an oversized newline message gets -32700, and the next line is still answered", async () => {
    const replies = await exchange("x".repeat(MAX_MESSAGE_BYTES + 10), "\n", `${JSON.stringify(ping(8))}\n`);
    expect(replies.map((r) => r.error?.code ?? r.id)).toEqual([-32700, 8]);
  });

  test("H11: at EOF a last unterminated line is answered and a truncated frame gets -32700", async () => {
    expect((await exchange(JSON.stringify(ping(9)))).map((r) => r.id)).toEqual([9]);
    const truncated = await exchange(frame(ping(1)), "Content-Length: 50\r\n\r\n{\"jsonrpc\"");
    expect(truncated.map((r) => r.error?.code ?? r.id)).toEqual([1, -32700]);
  });

  test("H11: the reader holds bounded memory under endless garbage", () => {
    const events: FrameEvent[] = [];
    const reader = createFrameReader((e) => events.push(e));
    reader.push(Buffer.from("Content-Length: -1\r\n\r\n"));
    for (let i = 0; i < 50; i++) reader.push(Buffer.alloc(64 * 1024, 0x61));
    reader.push(Buffer.from(frame(ping(3))));
    reader.end();
    expect(events.map((e) => e.kind)).toEqual(["error", "message"]);
  });

  test("H11/L2: hedateru_verify rejects a malformed baseUrl with JSON-RPC -32602, never exit 3", async () => {
    const mcp = mcpClient();
    for (const baseUrl of ["http://", "ftp://x.test", "http://user:pw@127.0.0.1", "not a url", 42]) {
      const reply = await mcp.call("tools/call", { name: "hedateru_verify", arguments: { baseUrl, config: config(readTarget()) } });
      expect(reply.error.code).toBe(-32602);
      expect(reply.result).toBeUndefined();
    }
    const unknown = await mcp.call("tools/call", { name: "sk_live_tool", arguments: {} });
    expect(unknown.error).toEqual({ code: -32602, message: "Unknown tool" });
    await mcp.close();
  });

  test("H11: an unterminated malformed Content-Length still delivers an immediate ping frame or line", async () => {
    for (const next of [frame(ping(2)), `${JSON.stringify(ping(3))}\n`, JSON.stringify(ping(4))]) {
      const replies = await exchange("Content-Length: nope\r\n", next);
      expect(replies.map((r) => r.error?.code ?? r.id)).toEqual([-32700, typeof next === "string" && next.includes("Content-Length") ? 2 : next.includes('"id":3') ? 3 : 4]);
    }
    const falseBodyNewline = await exchange('Content-Length: -5\r\n\r\n{"note":"Content-Length: 5"}\n', frame(ping(7)));
    expect(falseBodyNewline.map((r) => r.error?.code ?? r.id)).toEqual([-32700, 7]);
  });

  test("H11: a rejected frame's body is never executed as a separate JSON-RPC request", async () => {
    const ping8Line = `${JSON.stringify(ping(8))}\n`;
    for (const bad of [`Content-Length: 38\r\nBadHeaderWithoutColon\r\n\r\n${ping8Line}`, `Content-Length: 38\r\n${ping8Line}`]) {
      const replies = await exchange(bad, frame(ping(9)));
      expect(replies.map((r) => r.error?.code ?? r.id)).toEqual([-32700, 9]);
    }
  });

  test("H11: exact MAX_HEADER_BYTES acceptance is invariant to chunk splits", async () => {
    const body = JSON.stringify(ping(5));
    const prefix = `Content-Length: ${Buffer.byteLength(body)}\r\nX-Pad: `;
    const exact = `${prefix}${"a".repeat(MAX_HEADER_BYTES - prefix.length)}\r\n\r\n${body}`;
    expect(exact.indexOf("\r\n\r\n")).toBe(MAX_HEADER_BYTES);
    for (const splitAt of [64, MAX_HEADER_BYTES, MAX_HEADER_BYTES + 1, MAX_HEADER_BYTES + 3, MAX_HEADER_BYTES + 4]) {
      const replies = await exchange(exact.slice(0, splitAt), exact.slice(splitAt));
      expect(replies).toEqual([{ jsonrpc: "2.0", id: 5, result: {} }]);
    }
    const over = `${prefix}${"a".repeat(MAX_HEADER_BYTES + 1 - prefix.length)}\r\n\r\n${body}`;
    for (const splitAt of [64, MAX_HEADER_BYTES + 1, MAX_HEADER_BYTES + 4]) {
      const replies = await exchange(over.slice(0, splitAt), over.slice(splitAt));
      expect(replies.map((r) => r.error?.code)).toEqual([-32700]);
    }
  });
});

// ---------- M1 ----------

describe("M1: the shared-cache probe also asks anonymously", () => {
  test("M1: an anonymous hit on the victim's cached response is a cache leak", async () => {
    const app = await docApp((req, doc) => (req.who === "anon" ? json(200, { title: doc }, { "x-cache": "HIT" }) : json(403, {})));
    const report = await new HedateruOracleEngine().verify({ baseUrl: app.url, config: config(readTarget({ id: "dash", layer: "cache" })) });
    expect(report.rootCauses.map((r) => [r.code, r.witness.principal])).toEqual([["CACHE_CROSS_TENANT_LEAK", "anon"]]);
    expect(app.requests.filter((r) => r.path === "/doc/r1").map((r) => r.who)).toEqual(["victim", "attacker", "anon"]);
  });

  test("M1: the demo's leaking dashboard is reproduced by attacker and anon", async () => {
    const demo = await startDemoApp("faulty");
    try {
      const report = await new HedateruOracleEngine().verify({ baseUrl: demo.baseUrl, config: demo.config(["dashboard"]) });
      expect(report.rootCauses.map((r) => [r.witness.principal, r.alsoReproducedBy])).toEqual([["attacker", ["anon"]]]);
    } finally {
      await demo.close();
    }
  });
});

// ---------- M4 / M5 / M6 (CLI + OFP) ----------

describe("M4/M5/M6: bounded, canonical, non-echoing input", () => {
  let dir: string;
  let report: VerifyReport;
  let capsuleText: string;
  beforeAll(async () => {
    ensureBuilt();
    dir = mkdtempSync(join(tmpdir(), "hedateru-m4-"));
    const demo = await startDemoApp("faulty");
    try {
      report = await new HedateruOracleEngine().verify({ baseUrl: demo.baseUrl, config: demo.config() });
    } finally {
      await demo.close();
    }
    const packed = packHedateruOfp(report);
    if (!packed.ok) throw new Error("pack failed");
    capsuleText = JSON.stringify(packed.value);
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const file = (name: string, text: string) => (writeFileSync(join(dir, name), text), join(dir, name));

  test("M4: a capsule over 4096 raw bytes is refused even when it is only whitespace padding", async () => {
    const padded = capsuleText.replace("{", `{${" ".repeat(OFP_MAX_BYTES)}`);
    expect(JSON.stringify(JSON.parse(padded)).length).toBeLessThan(OFP_MAX_BYTES);
    const res = await runCli(["feedback", "pack", file("padded.json", padded)]);
    expect(res.code).toBe(2);
    expect(res.stderr).toContain(`capsule exceeds ${OFP_MAX_BYTES} bytes`);
  });

  test("M4: oversized config and report files are refused with exit 2", async () => {
    const bigConfig = file("big-config.json", JSON.stringify({ pad: "x".repeat(256 * 1024) }));
    const cfg = await runCli(["verify", "http://127.0.0.1:1", "--config", bigConfig]);
    expect(cfg.code).toBe(2);
    expect(cfg.stderr).toContain("config file exceeds 262144 bytes");
    const bigReport = file("big-report.json", JSON.stringify({ ...report, pad: "x".repeat(1024 * 1024) }));
    const rep = await runCli(["feedback", "pack", bigReport]);
    expect(rep.code).toBe(2);
    expect(rep.stderr).toContain("input file exceeds 1048576 bytes");
  });

  test("M5: duplicate keys and Unicode escapes in a capsule are refused", async () => {
    const duplicate = capsuleText.replace('"partial":', '"partial":false,"partial":');
    const escapedValue = capsuleText.replace('"ofp/1"', '"\\u006ffp/1"');
    const escapedKey = capsuleText.replace('"schema"', '"\\u0073chema"');
    for (const raw of [duplicate, escapedValue, escapedKey]) {
      expect(JSON.parse(raw)).toBeTruthy();
      expect(parseHedateruOfp(raw)).toEqual({ ok: false, errors: ["capsule is not canonical JSON (duplicate keys or escape sequences)"] });
      expect((await runCli(["feedback", "pack", file("dup.json", raw)])).code).toBe(2);
    }
    expect(parseHedateruOfp(capsuleText).ok).toBe(true);
  });

  test("M6: stderr never echoes unknown keys, URLs, queries, flags or commands", async () => {
    const secrets = ["sk_live_LEAKKEY", "secret.example", "token=abc", "hunter2", "sk_live_CMD", "SECRETPATH"];
    const runs = [
      await runCli(["verify", "http://127.0.0.1:1", "--config", file("keys.json", JSON.stringify({ sk_live_LEAKKEY: 1, principals: {}, targets: [] }))]),
      await runCli(["verify", "ftp://secret.example/?token=abc", "--config", "c.json"]),
      await runCli(["demo", "--token=hunter2"]),
      await runCli(["sk_live_CMD"]),
      await runCli(["verify", "http://127.0.0.1:1", "--config", "/no/SECRETPATH.json"]),
      await runCli(["feedback", "pack", file("cap-key.json", capsuleText.replace('"tool":', '"sk_live_LEAKKEY":1,"tool":'))]),
    ];
    for (const run of runs) {
      expect(run.code).toBe(2);
      for (const s of secrets) expect(run.stderr).not.toContain(s);
    }
  });

  test("M6: a report whose counts contradict its lists is refused", async () => {
    const contradictions: VerifyReport[] = [
      { ...report, summary: { ...report.summary, errorCount: 0 } },
      { ...report, rootCauses: [] },
      { ...report, partial: true },
      { ...report, summary: { ...report.summary, incompleteCount: 2 } },
      { ...report, summary: { ...report.summary, checksRun: 1 } },
    ];
    for (const bad of contradictions) expect(packHedateruOfp(bad).ok).toBe(false);
    expect(packHedateruOfp(report).ok).toBe(true);
    const res = await runCli(["feedback", "pack", file("contradiction.json", JSON.stringify(contradictions[0]))]);
    expect(res.code).toBe(2);
    expect(res.stderr).toContain("summary.errorCount does not match rootCauses");
  });

  test("M4/M5: an oversized or duplicate hybrid with escaped \\u0073chema and report fields is refused", async () => {
    const hybrid = { ...report, schema: "ofp/1", pad: "x".repeat(4300) };
    const rawHybrid = JSON.stringify(hybrid).replace('"schema":', '"\\u0073chema":"bad","\\u0073chema":');
    expect(Buffer.byteLength(rawHybrid, "utf8")).toBeGreaterThan(OFP_MAX_BYTES);
    expect(packHedateruOfp(hybrid).ok).toBe(false);
    expect((await runCli(["feedback", "pack", file("hybrid-over.json", rawHybrid)])).code).toBe(2);

    const shortHybrid = JSON.stringify({ ...report, schema: "ofp/1" }).replace('"schema":', '"\\u0073chema":');
    expect((await runCli(["feedback", "pack", file("hybrid-short.json", shortHybrid)])).code).toBe(2);
  });

  test("N1: feedback pack JSON output always fits 4096 bytes and round-trips on re-input (12 targets / 24 leaks)", async () => {
    const methods = ["GET", "POST", "PUT", "PATCH"] as const;
    const layers = ["app-server-action", "api-route", "storage"] as const;
    const causes = Array.from({ length: 24 }, (_, i) => ({
      ...report.rootCauses[0]!,
      id: `CROSS_TENANT_READ_LEAK:t${i}:000000${String(i).padStart(2, "0")}`,
      code: (i % 2 === 0 ? "CROSS_TENANT_READ_LEAK" : "UNAUTH_READ_LEAK") as VerifyReport["rootCauses"][number]["code"],
      target: { id: `t${Math.floor(i / 2)}`, method: methods[i % methods.length]!, path: `/api/t${i}`, layer: layers[Math.floor(i / 8)]! },
      witness: {
        ...report.rootCauses[0]!.witness,
        principal: (i % 2 === 0 ? (i % 4 === 0 ? "attacker" : "attacker+spoof") : "anon") as "attacker" | "attacker+spoof" | "anon",
      },
    }));
    const bigReport: VerifyReport = {
      ...report,
      partial: false,
      summary: { errorCount: 24, incompleteCount: 0, checksRun: 36 },
      rootCauses: causes,
      incomplete: [],
    };
    const packed = await runCli(["feedback", "pack", file("report24.json", JSON.stringify(bigReport))]);
    expect(packed.code).toBe(0);
    expect(Buffer.byteLength(packed.stdout, "utf8")).toBeLessThanOrEqual(OFP_MAX_BYTES);
    const reinput = await runCli(["feedback", "pack", file("reinput24.json", packed.stdout)]);
    expect(reinput.code).toBe(0);
    expect(JSON.parse(reinput.stdout)).toEqual(JSON.parse(packed.stdout));
  });

  test("N1: an exact 4096-byte canonical capsule round-trips through feedback pack with exit 0", async () => {
    const findings: {
      code: "CROSS_TENANT_READ_LEAK";
      invariantId: "no-cross-tenant-read";
      layer: "cache" | "storage" | "api-route" | "app-server-action";
      principal: "anon" | "attacker" | "attacker+spoof";
      method: "GET" | "POST" | "DELETE";
    }[] = [];
    const serialize = (list: typeof findings) => {
      const body = {
        schema: "ofp/1" as const,
        tool: "hedateru" as const,
        version: "0.1.0" as const,
        exitCode: 1 as const,
        partial: false,
        summary: { errorCount: list.length, incompleteCount: 0, checksRun: list.length },
        findings: list,
      };
      return JSON.stringify({ ...body, reproHash: computeHedateruReproHash(body) });
    };
    const mk = (): (typeof findings)[number] => ({
      code: "CROSS_TENANT_READ_LEAK",
      invariantId: "no-cross-tenant-read",
      layer: "cache",
      principal: "anon",
      method: "GET",
    });
    while (Buffer.byteLength(serialize([...findings, mk()]), "utf8") <= OFP_MAX_BYTES) findings.push(mk());
    for (const f of findings) {
      if (OFP_MAX_BYTES - Buffer.byteLength(serialize(findings), "utf8") >= 12) f.layer = "app-server-action";
    }
    for (const f of findings) {
      if (OFP_MAX_BYTES - Buffer.byteLength(serialize(findings), "utf8") >= 10) f.principal = "attacker+spoof";
    }
    for (const f of findings) {
      const rem = OFP_MAX_BYTES - Buffer.byteLength(serialize(findings), "utf8");
      if (rem >= 3) f.method = "DELETE";
      else if (rem >= 1) f.method = "POST";
    }
    const exactCapsule = serialize(findings);
    expect(Buffer.byteLength(exactCapsule, "utf8")).toBe(OFP_MAX_BYTES);
    expect(parseHedateruOfp(exactCapsule).ok).toBe(true);

    const out = await runCli(["feedback", "pack", file("exact4096.json", exactCapsule)]);
    expect(out.code).toBe(0);
    expect(Buffer.byteLength(out.stdout, "utf8")).toBe(OFP_MAX_BYTES);
    const roundtrip = await runCli(["feedback", "pack", file("roundtrip4096.json", out.stdout)]);
    expect(roundtrip.code).toBe(0);
    expect(roundtrip.stdout).toBe(out.stdout);
  });
});

// ---------- M7 / M8 / L1 (demo app) ----------

describe("M7/M8/L1: the demo app", () => {
  test("M7: keys are NOT NULL and an owner must belong to the row's tenant", async () => {
    const db = await openMemoryDatabase();
    try {
      db.exec(DEMO_SCHEMA);
      db.exec("INSERT INTO tenants (id, name) VALUES ('ta', 'A'), ('tb', 'B')");
      db.exec("INSERT INTO users (id, tenant_id, email) VALUES ('ua', 'ta', 'a@x.invalid'), ('ub', 'tb', 'b@x.invalid')");
      const cases = [
        "INSERT INTO tenants (id, name) VALUES (NULL, 'n')",
        "INSERT INTO users (id, tenant_id, email) VALUES (NULL, 'ta', 'e')",
        "INSERT INTO documents (id, tenant_id, owner_id, title, body) VALUES (NULL, 'ta', 'ua', 't', 'b')",
        "INSERT INTO storage_objects (id, tenant_id, owner_id, content) VALUES (NULL, 'ta', 'ua', 'c')",
        "INSERT INTO documents (id, tenant_id, owner_id, title, body) VALUES ('d1', 'ta', 'ub', 't', 'b')",
        "INSERT INTO storage_objects (id, tenant_id, owner_id, content) VALUES ('o1', 'ta', 'ub', 'c')",
      ];
      for (const sql of cases) expect(() => db.exec(sql)).toThrow();
      db.exec("INSERT INTO documents (id, tenant_id, owner_id, title, body) VALUES ('d1', 'ta', 'ua', 't', 'b')");
      db.exec("INSERT INTO storage_objects (id, tenant_id, owner_id, content) VALUES ('o1', 'tb', 'ub', 'c')");
    } finally {
      db.close();
    }
  });

  test("M8: a write whose body was still streaming when the mode changed never lands in the new mode's database", async () => {
    const demo = await startDemoApp("faulty");
    try {
      const cookie = `hdtr_session=${demo.config().principals.victim.cookies.hdtr_session}`;
      const body = JSON.stringify({ title: "late write", body: "x" });
      const url = new URL("/api/documents", demo.baseUrl);
      const req = request(url, { method: "POST", headers: { cookie, "content-type": "application/json", "content-length": Buffer.byteLength(body) } });
      const response = new Promise<number>((resolve) => req.on("response", (res) => (res.resume(), resolve(res.statusCode ?? 0))));
      req.write(body.slice(0, 5));
      await sleep(100); // the handler has started and is waiting for the rest of the body
      demo.setMode("repaired");
      req.end(body.slice(5));
      expect(await response).toBe(503);
      const list = await fetch(new URL("/api/documents", demo.baseUrl), { headers: { cookie } });
      expect(await list.json()).toEqual({ data: [] });
    } finally {
      await demo.close();
    }
  });

  test("L1: opening databases concurrently never touches process.emitWarning", async () => {
    const before = process.emitWarning;
    const opening = Promise.all([openMemoryDatabase(), openMemoryDatabase()]);
    expect(process.emitWarning).toBe(before);
    const dbs = await opening;
    expect(process.emitWarning).toBe(before);
    for (const db of dbs) db.close();
  });
});
