---
name: hedateru
description: Zero-test real-runtime tenant-isolation oracle. Use when building, reviewing or fixing multi-tenant authz, Supabase RLS, Next.js Server Actions or route handlers, storage buckets, or shared caches, to prove with per-run canaries that tenant B, an anonymous caller or a spoofed tenant header cannot read, write or cache-hit tenant A's data.
---

# hedateru

Prove tenant isolation on the running app. Don't argue it from the policy or the code.

## Loop

1. See the proof once: `npx -y @sakimyto/hedateru demo --format json`. Expect `counts: [1, 1, 0]` and exit `0`.
2. Write `hedateru.json` with victim, attacker (and optional anon) test sessions with different credentials, and one target per endpoint. Every target has a `seed` that plants `{canary}` as the victim. `{canary}` goes only in `seed` and `writePayload`. Use write probes (`writePayload` with `{canary}` + `verifyPath`; DELETE always needs both) only against disposable data.
3. Run `npx @sakimyto/hedateru verify <url> --config hedateru.json --source . --format json`.
4. Fix each `rootCauses[]` entry at its `sourceHint` (`file:line`) using `fixHint`. Scope by the session tenant, never by a client header.
5. Re-run `verify` in the same MCP session (`hedateru_verify`) until `delta.fixed` holds every ID and the exit code is `0`.

## Reading the result

- Exit `1`: confirmed leak. Exit `3`: incomplete. Do not call it fixed, check `incomplete[]` (timeouts, HTTP 429/5xx, seed, control or readback failures). Exit `2`: bad flags, config or capsule.
- `delta.remaining` after an edit means the edit was cosmetic. Prior findings from probes that did not complete also stay there.
- Codes: `CROSS_TENANT_READ_LEAK`, `CROSS_TENANT_WRITE_LEAK`, `UNAUTH_READ_LEAK`, `CACHE_CROSS_TENANT_LEAK`, `STORAGE_CROSS_TENANT_LEAK`.

## Laws

1. A leak is an exact match on the victim's per-run canary in another principal's response.
2. No victim control, no verdict: the probe is incomplete, not clean.
3. Incomplete never means fixed.
4. Reports and `ofp/1` capsules carry no credentials, URLs, query strings, response keys or bodies.
5. Requests never leave the target origin and never follow a redirect.

DB影響: 検証用インメモリSQLiteのみ. Share findings only through `hedateru feedback pack`, and only with the user's consent.
