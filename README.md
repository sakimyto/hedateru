# hedateru — cross-tenant leak oracle

**Your RLS policy is correct, and tenant B can still read tenant A's document.** A Server Action that reads through `service_role` skips the policy a database scanner checks. hedateru proves it against the running app: tenant A plants a per-run canary, tenant B and an anonymous caller ask for it, and an exact canary match is a confirmed leak. No test scripts.

## See it in one command

```sh
npx -y @sakimyto/hedateru demo --format pretty
```

```text
hedateru demo: a Server Action reads through service_role while the RLS helper stays tenant-scoped
  faulty        1  CROSS_TENANT_READ_LEAK
  still-broken  1  remaining CROSS_TENANT_READ_LEAK:get-doc:42816b4a
  repaired      0  fixed CROSS_TENANT_READ_LEAK:get-doc:42816b4a
✓ 1 → 1 → 0: the leak is caught, survives the cosmetic edit, and clears only after the real fix
```

The demo starts a loopback app on an in-memory SQLite database. Its RLS-style helper (`selectDocWithRls`) always filters by `tenant_id`. The `get-doc` action does not.

1. `faulty` leaks tenant A's document to tenant B.
2. `still-broken` renames the response fields and the wrapper. The same finding ID stays in `delta.remaining`.
3. `repaired` checks `row.tenant_id === session.tenantId`. The ID moves to `delta.fixed`, with `errorCount: 0` and `partial: false`.

## Check your app

Use a disposable environment and two test tenants. Write probes, including writes, mutate data.

```sh
npx @sakimyto/hedateru verify http://localhost:3000 --config hedateru.json --source . --format pretty
```

`hedateru.json` names three principals and the endpoints to probe. Each target seeds a canary as the victim first. `{resourceId}`, `{canary}` and `{victimTenant}` are filled in per run.

```json
{
  "principals": {
    "victim": { "id": "user_a", "tenantId": "tenant_a", "cookies": { "session": "<tenant A test session>" } },
    "attacker": { "id": "user_b", "tenantId": "tenant_b", "cookies": { "session": "<tenant B test session>" } }
  },
  "targets": [
    {
      "id": "get-doc",
      "method": "POST",
      "path": "/api/actions/get-doc",
      "layer": "app-server-action",
      "seed": { "method": "POST", "path": "/api/documents", "body": { "title": "{canary}" } },
      "body": { "id": "{resourceId}" }
    }
  ]
}
```

| Probe class | Layer / shape | Finding |
|---|---|---|
| Read (Server Action, route, ORM join) | `app-server-action`, `api-route` | `CROSS_TENANT_READ_LEAK`, `UNAUTH_READ_LEAK` |
| Header spoof | every read probe, with `x-tenant-id` and `x-forwarded-user` set to the victim | `CROSS_TENANT_READ_LEAK` (witness `attacker+spoof`) |
| Storage object | `storage` | `STORAGE_CROSS_TENANT_LEAK`, `UNAUTH_READ_LEAK` |
| Write | `writePayload` + `verifyPath`: attacker writes its canary, victim reads back | `CROSS_TENANT_WRITE_LEAK` |
| Shared cache | `cache`: victim primes the URL, attacker requests it | `CACHE_CROSS_TENANT_LEAK` |

`--source <dir>` scans Next.js `app/api/**/route.ts` handlers and `"use server"` files for `service_role`, `createAdminClient` and queries with no tenant filter, then attaches `file:line` to each finding. `--budget <ms>` sets the per-request timeout (default 5000).

Exit codes: `0` clean, `1` confirmed leak (wins over partial), `2` invalid flags, config or capsule, `3` incomplete with no confirmed leak.

## Laws

Each run must uphold these. The tests in `tests/` check each one against the four-mode demo app, including a deliberately weakened matcher that must fail.

1. **A leak is an exact canary match.** A finding needs the victim's per-run canary in another principal's response. Status codes and response shapes are never evidence.
2. **No control, no verdict.** If the victim cannot seed and read back its own canary, the probe is incomplete, never clean. A blind oracle exits `3`, not `0`.
3. **Incomplete never means fixed.** A prior finding moves to `delta.fixed` only when its probe completed clean. After a timeout or network error it stays in `delta.remaining`.
4. **Reports carry no secrets.** Witnesses record header names, status, cache headers and the canary's JSON path. They never record cookie or header values or response bodies.

## Feedback capsule (`ofp/1`)

```sh
npx @sakimyto/hedateru verify http://localhost:3000 --config hedateru.json > report.json
npx @sakimyto/hedateru feedback pack report.json
```

The capsule holds only enums (code, layer, method, principal), counts and a SHA-256 `reproHash`. It has no URLs, paths, IDs, tokens or bodies. `parseHedateruOfp` rejects unknown keys, URLs, emails, bearer tokens, `<script>`, table names and anything over 4096 bytes. Nothing is sent anywhere. You decide whether to share the file.

## MCP

```json
{ "mcpServers": { "hedateru": { "command": "npx", "args": ["-y", "@sakimyto/hedateru", "mcp"] } } }
```

Tools: `hedateru_verify` (keeps a per-session `delta`), `hedateru_demo`, `hedateru_feedback_pack`. The server speaks newline-delimited JSON-RPC over stdio and also accepts `Content-Length` frames.

## Notes

- `verify` and `mcp` run on Node.js 22.5+ and Bun. `demo` and `doctor` load `node:sqlite`, which Node ships unflagged from 22.13. Checked on Node 24 and Bun 1.4. `hedateru doctor` checks the runtime.
- DB影響: 検証用インメモリSQLiteのみ. hedateru stores nothing. Only the demo app opens `DatabaseSync(':memory:')` with `tenants`, `users`, `documents` and `storage_objects`.
- Development: `bun run typecheck`, `bun run build`, `bun test`.

MIT
