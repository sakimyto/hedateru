import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  HedateruOracleEngine,
  OFP_MAX_BYTES,
  computeHedateruReproHash,
  packHedateruOfp,
  parseHedateruOfp,
  startDemoApp,
  type DemoApp,
  type HedateruOfp,
  type VerifyReport,
} from "../src/index.ts";

let app: DemoApp;
let report: VerifyReport;
let capsule: HedateruOfp;

beforeAll(async () => {
  app = await startDemoApp("faulty");
  report = await new HedateruOracleEngine().verify({ baseUrl: app.baseUrl, config: app.config() });
  const packed = packHedateruOfp(report);
  if (!packed.ok) throw new Error(packed.errors.join("; "));
  capsule = packed.value;
});
afterAll(() => app.close());

/** Rebuild a capsule with a fresh, valid hash so only the field under test can fail. */
function reseal(mutate: (c: Record<string, any>) => void): Record<string, any> {
  const copy = structuredClone(capsule) as Record<string, any>;
  mutate(copy);
  delete copy.reproHash;
  copy.reproHash = computeHedateruReproHash(copy as HedateruOfp);
  return copy;
}

describe("ofp/1 capsule", () => {
  test("packs a report into enums, counts and a hash only", () => {
    expect(Object.keys(capsule).sort()).toEqual(["exitCode", "findings", "partial", "reproHash", "schema", "summary", "tool", "version"]);
    expect(capsule.exitCode).toBe(1);
    expect(capsule.findings).toHaveLength(7);
    const text = JSON.stringify(capsule);
    expect(text).not.toContain("127.0.0.1");
    expect(text).not.toContain("/api/");
    expect(text).not.toContain("hdtr_canary_");
    expect(parseHedateruOfp(text)).toEqual({ ok: true, value: capsule });
  });

  test("reproHash is deterministic across runs and finding order", async () => {
    const again = await new HedateruOracleEngine().verify({ baseUrl: app.baseUrl, config: app.config() });
    const second = packHedateruOfp({ ...again, rootCauses: [...again.rootCauses].reverse() });
    expect(second.ok && second.value.reproHash).toBe(capsule.reproHash);
    const { reproHash, ...body } = capsule;
    expect(computeHedateruReproHash(body)).toBe(reproHash);
  });

  test.each([
    ["url", (c: Record<string, any>) => (c.findings[0].method = "https://evil.example/x")],
    ["bearer token", (c: Record<string, any>) => (c.findings[0].layer = "Bearer abc.def")],
    ["email", (c: Record<string, any>) => (c.findings[0].principal = "ops@corp.example")],
    ["script", (c: Record<string, any>) => (c.findings[0].code = "<script>alert(1)</script>")],
    ["table name", (c: Record<string, any>) => (c.findings[0].layer = "public.documents")],
  ])("rejects a %s anywhere in the capsule", (reason, mutate) => {
    const result = parseHedateruOfp(reseal(mutate));
    expect(result.ok).toBe(false);
    expect(!result.ok && result.errors.join("\n")).toContain(reason);
  });

  test("rejects unknown keys, oversize input, and a tampered hash", () => {
    const extra = parseHedateruOfp(reseal((c) => (c.findings[0].note = "hi")));
    expect(!extra.ok && extra.errors).toContain('$.findings[0]: unknown key "note"');
    const topExtra = parseHedateruOfp(reseal((c) => (c.debug = true)));
    expect(!topExtra.ok && topExtra.errors).toContain('$: unknown key "debug"');

    const big = parseHedateruOfp(JSON.stringify({ ...capsule, pad: "x".repeat(OFP_MAX_BYTES) }));
    expect(!big.ok && big.errors).toEqual([`capsule exceeds ${OFP_MAX_BYTES} bytes`]);

    const tampered = parseHedateruOfp({ ...capsule, exitCode: 0 });
    expect(!tampered.ok && tampered.errors).toEqual(["$.reproHash: does not match the capsule"]);
  });

  test("refuses to pack something that is not a hedateru report", () => {
    expect(packHedateruOfp({ tool: "other" }).ok).toBe(false);
    const sneaky = packHedateruOfp({ ...report, rootCauses: [{ ...report.rootCauses[0]!, target: { ...report.rootCauses[0]!.target, layer: "https://x.example" } }] });
    expect(sneaky.ok).toBe(false);
  });
});
