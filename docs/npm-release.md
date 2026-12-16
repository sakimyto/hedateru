# npm releases

The [Release workflow](../.github/workflows/release.yml) uses npm Trusted Publishing (OIDC) from the GitHub-hosted `publish` job. The npm package settings on <https://www.npmjs.com/package/@sakimyto/hedateru/access> must allow `sakimyto/hedateru` and `release.yml` (`npm publish` and `npm stage publish`), with **Publishing access** set to **Require two-factor authentication and disallow tokens**. No long-lived npm credential is needed. Only the `publish` job can request an OIDC `id-token`, after every release check succeeds. The `github-release` job has separate permissions and runs only for a stable `latest` release.

- **Stable release.** Merge the release preparation PR, then tag its commit on `main` with the exact `v<version>` from `package.json`. The workflow publishes the checked tarball with provenance to npm `latest`, then creates or updates the GitHub Release.
- **Beta release.** For an approved beta, tag the verified commit on `main` as `v<next-patch>-beta.<number>` (for example, `v0.1.1-beta.0` when `package.json` is `0.1.0`). Check the registry and Git tags first and choose an unused beta number. CI first verifies the source and tests at the committed stable version, then sets the prerelease version only in the build checkout, rebuilds, packs, and publishes to `beta`. It does not create a GitHub Release.
- **OIDC smoke release.** With approval to validate Trusted Publishing, tag a verified commit on `main` as `v<next-patch>-oidc.<number>` (for example, `v0.1.1-oidc.0` from `0.1.0`). CI runs the same source checks first, builds the prerelease tarball only in the isolated build checkout, and publishes with provenance to `oidc-smoke` instead of `latest`. It does not create a GitHub Release, and `workflow_dispatch` on a branch never publishes.

## Verify a published release from the registry

`--published` requires an npm CLI supporting `npm audit signatures --json --include-attestations` (verified on npm `11.12.1+`; older releases such as `11.4.2` omit `verified` attestation bundles, and `consumer-smoke.mjs --published` fails fast before contacting the registry if unsupported).

A successful publish job can precede CDN propagation. Wait until the expected version resolves through its dist-tag before re-checking; never repeat a successful publish.

```sh
npm view @sakimyto/hedateru dist-tags --json --prefer-online
node scripts/consumer-smoke.mjs --published
node scripts/consumer-smoke.mjs --published oidc-smoke
```

[scripts/consumer-smoke.mjs](../scripts/consumer-smoke.mjs) installs the requested channel in a temporary directory with install scripts disabled, runs `npm audit signatures --json --include-attestations`, matches the installed tarball SHA-512 against the verified SLSA Provenance v1 attestation subject, binds repository (`sakimyto/hedateru`), workflow (`.github/workflows/release.yml`), tag ref, and resolved Git commit, then exercises the CLI, `demo`, ESM import, and `./package.json` export under Node without Bun. See [negative controls](../tests/published-evidence.test.mjs).
