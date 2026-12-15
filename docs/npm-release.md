# npm releases

The [Release workflow](../.github/workflows/release.yml) uses npm Trusted Publishing (OIDC) from the `publish` job for `v0.1.1+` releases once `@sakimyto/hedateru` exists on npm and Trusted Publishing is configured on `npmjs.com`.

## Trusted Publisher setup (one-time after initial `0.1.0` publish)

1. Open <https://www.npmjs.com/package/@sakimyto/hedateru/access>
2. Under **Trusted Publisher**, add **GitHub Actions**:
   - **Organization / user**: `sakimyto`
   - **Repository**: `hedateru`
   - **Workflow filename**: `release.yml`
3. Under **Publishing access**, select **Require two-factor authentication and disallow tokens**, then revoke any temporary bootstrap Granular Access Token.

## Verify a published release

```sh
npm view @sakimyto/hedateru dist-tags --json --prefer-online
node scripts/consumer-smoke.mjs --published
```
