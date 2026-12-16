// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";

// Only consume bundles returned by a successful npm audit signatures invocation.
// The CLI verifies the signatures. We must still bind the subject and source to
// this package, version, release workflow and independently resolved Git tag.
export function checkPublishedEvidence({ audit, installed, version, commit }) {
  const name = "@sakimyto/hedateru";
  const registry = "https://registry.npmjs.org/";
  assert.match(version, /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?:oidc|beta)\.(0|[1-9][0-9]*))?$/);
  assert.match(commit, /^[0-9a-f]{40}$/);
  assert.equal(installed.version, version, "npm tag has not reached this version");
  assert.equal(installed.resolved, `${registry}${name}/-/hedateru-${version}.tgz`);
  assert.match(installed.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/);
  const sha512 = Buffer.from(installed.integrity.slice(7), "base64").toString("hex");
  assert.deepEqual(audit.invalid, []);
  assert.deepEqual(audit.missing, []);
  assert.ok(
    Array.isArray(audit?.verified),
    "npm audit signatures JSON output is missing verified attestation bundles; use an npm CLI supporting `npm audit signatures --json --include-attestations` (verified on npm 11.12.1+)",
  );
  const matches = audit.verified.filter(
    (item) => item.name === name && item.version === version && item.location === `node_modules/${name}` && item.registry === registry,
  );
  assert.equal(matches.length, 1, "Expected one verified installation from the npm registry");
  const predicate = "https://slsa.dev/provenance/v1";
  const attestations = matches[0].attestationBundles.filter((item) => item.predicateType === predicate);
  assert.equal(attestations.length, 1, "Expected one verified SLSA provenance statement");
  const payload = attestations[0].bundle.dsseEnvelope.payload;
  const statement = JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
  assert.equal(statement.predicateType, predicate);
  assert.deepEqual(statement.subject, [{ name: `pkg:npm/%40sakimyto/hedateru@${version}`, digest: { sha512 } }]);
  const { externalParameters, resolvedDependencies } = statement.predicate.buildDefinition;
  const repository = "https://github.com/sakimyto/hedateru";
  const ref = `refs/tags/v${version}`;
  const { workflow } = externalParameters;
  assert.equal(workflow.repository, repository);
  assert.equal(workflow.path, ".github/workflows/release.yml");
  assert.equal(workflow.ref, ref);
  assert.ok(
    resolvedDependencies.some((d) => d.uri === `git+${repository}@${ref}` && d.digest.gitCommit === commit),
    "The signed source must match the Git tag commit",
  );
}
