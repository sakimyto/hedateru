// SPDX-License-Identifier: MIT
import { startDemoApp, type DemoMode } from "./demo-app.ts";
import { HedateruOracleEngine } from "./oracle.ts";
import type { SessionDelta, VerifyReport, ViolationCode } from "./types.ts";

export interface DemoStage {
  readonly mode: DemoMode;
  readonly errorCount: number;
  readonly partial: boolean;
  readonly delta?: SessionDelta;
}

export interface DemoResult {
  readonly ok: boolean;
  readonly code: ViolationCode;
  readonly id: string;
  readonly counts: readonly number[];
  readonly stages: readonly DemoStage[];
  readonly failure?: string;
}

/**
 * One engine session over one app: faulty -> still-broken -> repaired must read 1 -> 1 -> 0.
 * The Server Action reads through service_role, so a DB/RLS-level check passes while the route leaks.
 */
export async function runDemo(): Promise<DemoResult> {
  const app = await startDemoApp("faulty");
  const engine = new HedateruOracleEngine();
  const reports: VerifyReport[] = [];
  const stages: DemoStage[] = [];
  try {
    for (const mode of ["faulty", "still-broken", "repaired"] as const) {
      app.setMode(mode);
      const report = await engine.verify({ baseUrl: app.baseUrl, config: app.config(["get-doc"]), budgetMs: 3000 });
      reports.push(report);
      stages.push({ mode, errorCount: report.summary.errorCount, partial: report.partial, ...(report.delta ? { delta: report.delta } : {}) });
    }
  } finally {
    await app.close();
  }
  const [faulty, broken, repaired] = reports as [VerifyReport, VerifyReport, VerifyReport];
  const finding = faulty.rootCauses[0];
  const code = finding?.code ?? "CROSS_TENANT_READ_LEAK";
  const id = finding?.id ?? "";
  const counts = reports.map((r) => r.summary.errorCount);
  const failure =
    reports.some((r) => r.partial) ? "A probe did not complete. Repair unverified."
    : faulty.rootCauses.length !== 1 || code !== "CROSS_TENANT_READ_LEAK" ? "The faulty app did not yield exactly one CROSS_TENANT_READ_LEAK."
    : !same(broken.delta?.remaining, [id]) || broken.delta?.fixed.length || broken.delta?.newlyIntroduced.length ? "The cosmetic edit did not keep the original finding open."
    : !same(repaired.delta?.fixed, [id]) || repaired.delta?.remaining.length || repaired.summary.errorCount ? "The repair did not move the finding into delta.fixed."
    : undefined;
  return { ok: failure === undefined, code, id, counts, stages, ...(failure ? { failure } : {}) };
}

function same(a: readonly string[] | undefined, b: readonly string[]): boolean {
  return !!a && a.length === b.length && a.every((v, i) => v === b[i]);
}
