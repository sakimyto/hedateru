// SPDX-License-Identifier: MIT
import { appendFileSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const number = "(0|[1-9][0-9]*)";
const stable = new RegExp(`^${number}\\.${number}\\.${number}$`);

export function releasePlan(baseVersion: string, ref: string): { version: string; npmTag: "" | "latest" | "oidc-smoke" | "beta" } {
  const [matched, major, minor, patch] = stable.exec(baseVersion) ?? [];
  if (matched !== baseVersion || !major || !minor || !patch) throw new Error("package.json must have a stable version");
  if (!ref.startsWith("refs/tags/")) return { version: baseVersion, npmTag: "" };

  if (ref === `refs/tags/v${baseVersion}`) return { version: baseVersion, npmTag: "latest" };

  const nextPatch = `${major}.${minor}.${BigInt(patch) + 1n}`;
  for (const [kind, npmTag] of [["oidc", "oidc-smoke"], ["beta", "beta"]] as const) {
    const prefix = `refs/tags/v${nextPatch}-${kind}.`;
    const suffix = ref.slice(prefix.length);
    if (ref.startsWith(prefix) && /^(0|[1-9][0-9]*)$/.exec(suffix)?.[0] === suffix) {
      return { version: ref.slice("refs/tags/v".length), npmTag };
    }
  }
  throw new Error("Release tag must match package.json or name an OIDC smoke or beta build of the next patch");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (!process.env.GITHUB_REF || !process.env.GITHUB_OUTPUT) throw new Error("Missing GitHub release context");
  const { version: base } = JSON.parse(readFileSync("package.json", "utf8")) as { version: string };
  const { version, npmTag } = releasePlan(base, process.env.GITHUB_REF);
  appendFileSync(process.env.GITHUB_OUTPUT, `version=${version}\ntag=v${version}\nnpm_tag=${npmTag}\n`);
}
