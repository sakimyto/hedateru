// SPDX-License-Identifier: MIT
export * from "./types.ts";
export { CANARY_PREFIX, canaryToken, findCanary, newRunSeed, type CanaryMatcher, type ObservedResponse } from "./canary.ts";
export { parseHedateruConfig, type Parsed } from "./config.ts";
export { discoverProjectSources, resolveSourceHint, type DiscoveredSource, type SourceHint, type SourceHintKind } from "./discover.ts";
export { HedateruOracleEngine, DEFAULT_BUDGET_MS, computeDelta, probeClassOf, rootCauseId, type EngineOptions, type VerifyOptions } from "./oracle.ts";
export { DEMO_TARGETS, selectDocWithRls, startDemoApp, type DemoApp, type DemoMode } from "./demo-app.ts";
export { runDemo, type DemoResult, type DemoStage } from "./demo.ts";
export { OFP_MAX_BYTES, OFP_SCHEMA, computeHedateruReproHash, packHedateruOfp, parseHedateruOfp, type HedateruOfp, type HedateruOfpFinding } from "./ofp.ts";
export { runMcpServer } from "./mcp.ts";
