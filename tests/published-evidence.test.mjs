// SPDX-License-Identifier: MIT
import { expect, test } from "bun:test";
import { checkPublishedEvidence } from "../scripts/published-evidence.mjs";

function evidence(version = "0.1.1", mutate = () => {}) {
  const commit = "1".repeat(40);
  const bytes = Buffer.alloc(64, 42);
  const repository = "https://github.com/sakimyto/hedateru";
  const ref = `refs/tags/v${version}`;
  const predicateType = "https://slsa.dev/provenance/v1";
  const workflow = { repository, ref, path: ".github/workflows/release.yml" };
  const source = { uri: `git+${repository}@${ref}`, digest: { gitCommit: commit } };
  const subject = { name: `pkg:npm/%40sakimyto/hedateru@${version}`, digest: { sha512: bytes.toString("hex") } };
  const installed = {
    version,
    resolved: `https://registry.npmjs.org/@sakimyto/hedateru/-/hedateru-${version}.tgz`,
    integrity: "sha512-" + bytes.toString("base64"),
  };
  const verified = {
    name: "@sakimyto/hedateru",
    version,
    location: "node_modules/@sakimyto/hedateru",
    registry: "https://registry.npmjs.org/",
    attestationBundles: [],
  };
  const audit = { invalid: [], missing: [], verified: [verified] };
  const ctx = { workflow, source, subject, installed, verified, audit, version, commit };
  mutate(ctx);
  const statement = {
    predicateType,
    subject: [subject],
    predicate: { buildDefinition: { externalParameters: { workflow }, resolvedDependencies: [source] } },
  };
  const payload = Buffer.from(JSON.stringify(statement)).toString("base64");
  verified.attestationBundles.push({ predicateType, bundle: { dsseEnvelope: { payload } } });
  return { audit, installed, version: ctx.version, commit: ctx.commit };
}

test("release evidence binds the installed tarball to the trusted tag and workflow", () => {
  for (const version of ["0.1.1", "0.1.1-oidc.0", "0.1.1-beta.0"]) {
    expect(() => checkPublishedEvidence(evidence(version))).not.toThrow();
  }
  for (const change of [
    (x) => {
      x.installed.version = "0.1.0";
    },
    (x) => {
      x.version = "0.1.1-rc.0";
      x.installed.version = "0.1.1-rc.0";
    },
    (x) => {
      x.installed.resolved = "https://example.invalid/other.tgz";
    },
    (x) => {
      x.subject.digest.sha512 = "0".repeat(128);
    },
    (x) => {
      x.subject.name = "pkg:npm/other@0.1.1";
    },
    (x) => {
      x.workflow.repository += "-fork";
    },
    (x) => {
      x.workflow.path = ".github/workflows/test.yml";
    },
    (x) => {
      x.workflow.ref = "refs/heads/main";
    },
    (x) => {
      x.source.uri += "-fork";
    },
    (x) => {
      x.source.digest.gitCommit = "2".repeat(40);
    },
    (x) => {
      x.verified.registry = "https://example.invalid/";
    },
    (x) => {
      x.verified.location = "node_modules/other";
    },
    (x) => {
      x.audit.verified = [];
    },
    (x) => {
      x.audit.invalid.push({});
    },
    (x) => {
      x.audit.missing.push({});
    },
    (x) => {
      x.commit = "bad";
    },
  ]) {
    expect(() => checkPublishedEvidence(evidence("0.1.1", change))).toThrow();
  }
  const missing = evidence("0.1.1");
  missing.audit.verified[0].attestationBundles = [];
  expect(() => checkPublishedEvidence(missing)).toThrow();

  const legacy = evidence("0.1.1");
  delete legacy.audit.verified;
  expect(() => checkPublishedEvidence(legacy)).toThrow(/--include-attestations/);
});
