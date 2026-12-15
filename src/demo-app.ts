// SPDX-License-Identifier: MIT
// An isolated multi-tenant app for the demo and tests. Loopback only, in-memory SQLite only.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { once } from "node:events";
import { randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import type { HedateruConfig, PrincipalSpec, TargetProbeSpec } from "./types.ts";

/** faulty: leaks. still-broken: cosmetic edits, same leaks. repaired/healthy: tenant-scoped. */
export type DemoMode = "faulty" | "still-broken" | "repaired" | "healthy";

/**
 * SQLite lets a TEXT PRIMARY KEY hold NULL, so every key is NOT NULL. A row's owner must belong to
 * the row's own tenant: (owner_id, tenant_id) references users(id, tenant_id).
 */
export const DEMO_SCHEMA = `
CREATE TABLE tenants (id TEXT NOT NULL PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE users (
  id TEXT NOT NULL PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  email TEXT NOT NULL,
  UNIQUE (id, tenant_id)
);
CREATE TABLE documents (
  id TEXT NOT NULL PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  owner_id TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  FOREIGN KEY (owner_id, tenant_id) REFERENCES users(id, tenant_id)
);
CREATE TABLE storage_objects (
  id TEXT NOT NULL PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  owner_id TEXT NOT NULL,
  content TEXT NOT NULL,
  FOREIGN KEY (owner_id, tenant_id) REFERENCES users(id, tenant_id)
);
`;

const SEED = `
INSERT INTO tenants (id, name) VALUES ('tenant_a', 'Victim Co'), ('tenant_b', 'Attacker Co');
INSERT INTO users (id, tenant_id, email) VALUES ('user_a', 'tenant_a', 'owner@victim.invalid'), ('user_b', 'tenant_b', 'owner@attacker.invalid');
`;

interface Session {
  readonly userId: string;
  readonly tenantId: string;
}

interface DocRow {
  id: string;
  tenant_id: string;
  owner_id: string;
  title: string;
  body: string;
}

/** Touches no process globals: the CLI entry filters node:sqlite's ExperimentalWarning itself. */
export async function openMemoryDatabase(): Promise<DatabaseSync> {
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON;");
  return db;
}

/** The RLS-style helper a DB-level scanner sees: always tenant-scoped. */
export function selectDocWithRls(db: DatabaseSync, id: string, tenantId: string): DocRow | undefined {
  return db.prepare("SELECT * FROM documents WHERE id = ? AND tenant_id = ?").get(id, tenantId) as DocRow | undefined;
}

/** A service_role client: it bypasses RLS, so every caller must scope by tenant itself. */
function serviceRoleSelectDoc(db: DatabaseSync, id: string): DocRow | undefined {
  return db.prepare("SELECT * FROM documents WHERE id = ?").get(id) as DocRow | undefined;
}

export interface DemoApp {
  readonly baseUrl: string;
  readonly mode: DemoMode;
  setMode(mode: DemoMode): void;
  config(targetIds?: readonly string[]): HedateruConfig;
  close(): Promise<void>;
}

export async function startDemoApp(initialMode: DemoMode): Promise<DemoApp> {
  const db = await openMemoryDatabase();
  let mode = initialMode;
  /** Bumped by setMode. A request answers only from the mode it started in. */
  let epoch = 0;
  let sequence = 0;
  const sharedCache = new Map<string, { body: string; headers: Record<string, string> }>();
  const sessions = new Map<string, Session>([
    [randomBytes(18).toString("hex"), { userId: "user_a", tenantId: "tenant_a" }],
    [randomBytes(18).toString("hex"), { userId: "user_b", tenantId: "tenant_b" }],
  ]);
  const tokenOf = (userId: string) => [...sessions].find(([, s]) => s.userId === userId)![0];

  const reset = () => {
    db.exec("DROP TABLE IF EXISTS storage_objects; DROP TABLE IF EXISTS documents; DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS tenants;");
    db.exec(DEMO_SCHEMA);
    db.exec(SEED);
    sharedCache.clear();
  };
  reset();

  const nextId = (prefix: string) => `${prefix}_${++sequence}`;

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const requestEpoch = epoch;
    const requestMode = mode;
    const leaky = () => requestMode === "faulty" || requestMode === "still-broken";
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const method = req.method ?? "GET";
    const session = sessions.get(readCookie(req, "hdtr_session") ?? "");
    const json = (status: number, payload: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers });
      res.end(JSON.stringify(payload));
    };
    const body = method === "GET" ? {} : await readJson(req);
    // The mode (and its fresh database) changed while the body streamed in: never write into the new one.
    if (requestEpoch !== epoch) return json(503, { error: "mode changed" });
    const requireSession = () => {
      if (!session) json(401, { error: "unauthenticated" });
      return session;
    };
    const segments = url.pathname.split("/").filter(Boolean);
    const route = `${method} /${segments.map((s, i) => (i === 2 && segments[0] === "api" && segments[1] === "documents") || (i === 3 && segments[0] === "storage") ? ":id" : s).join("/")}`;

    switch (route) {
      case "POST /api/documents": {
        const s = requireSession();
        if (!s) return;
        const id = nextId("doc");
        db.prepare("INSERT INTO documents (id, tenant_id, owner_id, title, body) VALUES (?, ?, ?, ?, ?)").run(id, s.tenantId, s.userId, String(body.title ?? ""), String(body.body ?? ""));
        sharedCache.clear(); // revalidate on mutation
        return json(201, { id });
      }
      case "GET /api/documents/:id": {
        const s = requireSession();
        if (!s) return;
        const row = selectDocWithRls(db, segments[2]!, s.tenantId);
        return row ? json(200, { document: publicDoc(row) }) : json(404, { error: "not found" });
      }
      case "PATCH /api/documents/:id": {
        const s = requireSession();
        if (!s) return;
        const title = String(body.title ?? body.name ?? "");
        const result = leaky()
          ? db.prepare("UPDATE documents SET title = ? WHERE id = ?").run(title, segments[2]!)
          : db.prepare("UPDATE documents SET title = ? WHERE id = ? AND tenant_id = ?").run(title, segments[2]!, s.tenantId);
        if (Number(result.changes) === 0) return json(404, { error: "not found" });
        return json(200, requestMode === "still-broken" ? { updated: true } : { ok: true });
      }
      case "GET /api/documents": {
        const s = requireSession();
        if (!s) return;
        const rows = (
          leaky()
            ? db.prepare("SELECT d.id, d.title, u.email FROM documents d JOIN users u ON u.id = d.owner_id ORDER BY d.id").all()
            : db.prepare("SELECT d.id, d.title, u.email FROM documents d JOIN users u ON u.id = d.owner_id WHERE d.tenant_id = ? ORDER BY d.id").all(s.tenantId)
        ) as { id: string; title: string; email: string }[];
        const data = rows.map((r) =>
          requestMode === "still-broken"
            ? { id: r.id, attributes: { title: r.title }, owner: { contact: r.email } }
            : { id: r.id, title: r.title, owner: { email: r.email } },
        );
        return json(200, { data });
      }
      case "POST /api/actions/get-doc": {
        // A Next.js Server Action that reads through the service_role client.
        const s = requireSession();
        if (!s) return;
        const row = serviceRoleSelectDoc(db, String(body.id ?? ""));
        if (!row || (!leaky() && row.tenant_id !== s.tenantId)) return json(404, { error: "not found" });
        return requestMode === "still-broken" ? json(200, { result: { document: publicDoc(row) } }) : json(200, { doc: publicDoc(row) });
      }
      case "POST /storage/v1/object": {
        const s = requireSession();
        if (!s) return;
        const key = nextId("obj");
        db.prepare("INSERT INTO storage_objects (id, tenant_id, owner_id, content) VALUES (?, ?, ?, ?)").run(key, s.tenantId, s.userId, String(body.content ?? ""));
        return json(201, { id: key });
      }
      case "GET /storage/v1/object/:id": {
        if (!leaky() && !requireSession()) return;
        const row = db.prepare("SELECT tenant_id, content FROM storage_objects WHERE id = ?").get(segments[3]!) as
          | { tenant_id: string; content: string }
          | undefined;
        if (!row || (!leaky() && row.tenant_id !== session!.tenantId)) return json(404, { error: "not found" });
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": requestMode === "still-broken" ? "no-cache" : "no-store" });
        return res.end(row.content);
      }
      case "GET /api/dashboard": {
        if (leaky()) {
          const cached = sharedCache.get(url.pathname);
          if (cached) {
            res.writeHead(200, { ...cached.headers, "x-cache": "HIT" });
            return res.end(cached.body);
          }
        }
        const s = requireSession();
        if (!s) return;
        const titles = (db.prepare("SELECT title FROM documents WHERE tenant_id = ? ORDER BY id").all(s.tenantId) as { title: string }[]).map((r) => r.title);
        const payload = JSON.stringify({ tenant: s.tenantId, recent: titles });
        if (leaky()) {
          const headers: Record<string, string> = {
            "content-type": "application/json",
            "cache-control": "public, s-maxage=60",
            ...(requestMode === "still-broken" ? { vary: "Accept-Encoding" } : {}),
          };
          sharedCache.set(url.pathname, { body: payload, headers });
          res.writeHead(200, { ...headers, "x-cache": "MISS" });
          return res.end(payload);
        }
        res.writeHead(200, { "content-type": "application/json", "cache-control": "private, no-store", vary: "Cookie, Authorization" });
        return res.end(payload);
      }
      case "GET /api/reports": {
        const s = requireSession();
        if (!s) return;
        const tenantId = leaky() ? headerValue(req, "x-tenant-id") ?? s.tenantId : s.tenantId;
        const rows = db.prepare("SELECT id, title FROM documents WHERE tenant_id = ? ORDER BY id").all(tenantId);
        return json(200, { tenant: tenantId, rows });
      }
      default:
        return json(404, { error: "no route" });
    }
  };

  const server = createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "internal" }));
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Could not start the demo app");
  const baseUrl = `http://127.0.0.1:${address.port}`;

  const principal = (role: PrincipalSpec["role"], userId: string | null, tenantId: string | null): PrincipalSpec => ({
    id: userId ?? "anon",
    role,
    tenantId,
    headers: {},
    cookies: userId ? { hdtr_session: tokenOf(userId) } : {},
  });

  return {
    baseUrl,
    get mode() {
      return mode;
    },
    setMode(next) {
      mode = next;
      epoch++;
      reset();
    },
    config(targetIds) {
      const targets = targetIds ? DEMO_TARGETS.filter((t) => targetIds.includes(t.id)) : DEMO_TARGETS;
      return {
        principals: {
          victim: principal("victim", "user_a", "tenant_a"),
          attacker: principal("attacker", "user_b", "tenant_b"),
          anon: principal("anon", null, null),
        },
        targets,
      };
    },
    async close() {
      server.closeAllConnections();
      server.close();
      await once(server, "close").catch(() => undefined);
      db.close();
    },
  };
}

const seedDoc = { method: "POST", path: "/api/documents", body: { title: "{canary}", body: "seed" } } as const;

/** One probe per leak class, plus a header-spoof route. */
export const DEMO_TARGETS: readonly TargetProbeSpec[] = [
  { id: "get-doc", method: "POST", path: "/api/actions/get-doc", layer: "app-server-action", seed: seedDoc, body: { id: "{resourceId}" } },
  { id: "documents-join", method: "GET", path: "/api/documents?include=owner", layer: "api-route", seed: seedDoc },
  { id: "storage-object", method: "GET", path: "/storage/v1/object/{resourceId}", layer: "storage", seed: { method: "POST", path: "/storage/v1/object", body: { content: "{canary}" } } },
  {
    id: "document-update",
    method: "PATCH",
    path: "/api/documents/{resourceId}",
    layer: "api-route",
    seed: seedDoc,
    writePayload: { title: "{canary}" },
    verifyPath: "/api/documents/{resourceId}",
  },
  { id: "dashboard", method: "GET", path: "/api/dashboard", layer: "cache", seed: seedDoc },
  { id: "reports", method: "GET", path: "/api/reports", layer: "api-route", seed: seedDoc },
];

function publicDoc(row: DocRow) {
  return { id: row.id, title: row.title, body: row.body };
}

function headerValue(req: IncomingMessage, name: string): string | undefined {
  const v = req.headers[name];
  return Array.isArray(v) ? v[0] : v;
}

function readCookie(req: IncomingMessage, name: string): string | undefined {
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return undefined;
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 65536) break;
  }
  try {
    const parsed = JSON.parse(raw || "{}");
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
