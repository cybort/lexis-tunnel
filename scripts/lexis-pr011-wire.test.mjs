/**
 * PR-011 minimal production wiring tests (synthetic harness only).
 * No agent main, no bind/connect/DNS, no real config, no notifications.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { buildInProcessSnapshot, evaluateReadiness } from "./lexis-readiness.mjs";
import {
  createAgentDiagWiring,
  diagWiringIntent,
  WIRED_ALERT_RULE_IDS,
  createAlertEngine,
} from "./lexis-diag-synth.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const AGENT = resolve(HERE, "../public/agent/lexis-agent.mjs");

function enabledConfig(over = {}) {
  return {
    diag: {
      enabled: true,
      alerts: {
        enabled: true,
        localReceiver: "memory",
        fireHoldMs: 1_000,
        clearHoldMs: 3_000,
        ...(over.alerts || {}),
      },
      ...omit(over, ["alerts"]),
    },
  };
}

function omit(obj, keys) {
  const out = { ...obj };
  for (const k of keys) delete out[k];
  return out;
}

function reportOf({
  nowMonoMs = 0,
  livenessStatus = "READY",
  staticStatus = "READY",
  sessionReady = true,
  dnsReady = false,
  evidenceClass = "IN_PROCESS",
} = {}) {
  const snap = buildInProcessSnapshot(
    {
      ownerGeneration: 1,
      role: "edge",
      mode: "system-forward",
      platform: "linux",
      heartbeatSec: 15,
      heartbeatValidated: true,
      listenerCount: 1,
      takeoverApplied: true,
      requiredPeersDefined: true,
      requiredPeersAllEstablished: sessionReady,
      requiredPeersAnyMissing: !sessionReady,
      outboundEstablishedCount: sessionReady ? 1 : 0,
      dnsListening: dnsReady,
      dnsHijacked: dnsReady,
      producer: {
        static: {
          status: staticStatus,
          reasonCode: staticStatus === "READY" ? "config_loaded" : "config_reload_failed",
          observedAtMonoMs: nowMonoMs,
          expiresAtMonoMs: nowMonoMs + 30_000,
          ownerGeneration: 1,
          generation: 1,
        },
        session: {
          observedAtMonoMs: nowMonoMs,
          expiresAtMonoMs: nowMonoMs + 30_000,
          ownerGeneration: 1,
          generation: 1,
        },
      },
    },
    nowMonoMs,
  );
  if (livenessStatus !== "READY") {
    snap.liveness = {
      ...snap.liveness,
      status: livenessStatus,
      reasonCode: "process_not_serving",
    };
  }
  if (evidenceClass !== "IN_PROCESS") snap.evidenceClass = evidenceClass;
  return evaluateReadiness({ ...snap, nowMonoMs });
}

function stepThrough(wiring, reportFactory, times) {
  const last = [];
  for (const t of times) {
    last.push(wiring.observe({ report: reportFactory(t), nowMonoMs: t }));
  }
  return last;
}

test("PR011-wire: default or illegal switches stay off with zero events", () => {
  const bad = [
    {},
    { diag: {} },
    { diag: { enabled: "true", alerts: { enabled: true, localReceiver: "memory" } } },
    { diag: { enabled: 1, alerts: { enabled: true, localReceiver: "memory" } } },
    { diag: { enabled: true } },
    { diag: { enabled: true, alerts: { enabled: "true", localReceiver: "memory" } } },
    { diag: { enabled: true, alerts: { enabled: true } } },
    { diag: { enabled: true, alerts: { enabled: true, localReceiver: "none" } } },
    { diag: { enabled: true, alerts: { enabled: true, localReceiver: "file" } } },
    { diag: { enabled: true, alerts: { enabled: true, localReceiver: "memory", fireHoldMs: 5_000, clearHoldMs: 1_000 } } },
    { diag: { enabled: true, alerts: { enabled: true, localReceiver: "memory", fireHoldMs: -1 } } },
    { diag: { probes: { enabled: true }, notify: { external: true } } },
  ];
  const offReasons = [];
  for (const cfg of bad) {
    const intent = diagWiringIntent(cfg);
    assert.equal(intent.enabled, false, JSON.stringify(cfg));
    const w = createAgentDiagWiring(cfg);
    assert.equal(w.enabled, false);
    const liveDown = (t) => reportOf({ nowMonoMs: t, livenessStatus: "NOT_READY" });
    stepThrough(w, liveDown, [0, 1_000, 2_000, 5_000, 10_000]);
    assert.equal(w.events().length, 0, JSON.stringify(cfg));
    assert.deepEqual(w.firing(), []);
    offReasons.push(intent.reason);
  }
  assert.ok(offReasons.includes("missing"));
  assert.ok(offReasons.includes("diag_disabled"));
  assert.ok(offReasons.includes("alerts_disabled"));
  assert.ok(offReasons.includes("receiver_not_memory"));
  assert.ok(offReasons.includes("illegal_hold"));
  console.log(JSON.stringify({ defaultOffCases: bad.length }));
});

test("PR011-wire: enabled liveness/static/egress fire and clear; negatives do not fire", () => {
  const cfg = enabledConfig();
  assert.equal(diagWiringIntent(cfg).enabled, true);

  const live = createAgentDiagWiring(cfg);
  const liveDown = (t) => reportOf({ nowMonoMs: t, livenessStatus: "NOT_READY" });
  const mid = live.observe({ report: liveDown(0), nowMonoMs: 0 });
  assert.equal(mid.fired.length, 0);
  const fired = live.observe({ report: liveDown(1_000), nowMonoMs: 1_000 });
  assert.equal(fired.fired.some((e) => e.ruleId === "liveness_not_ready"), true);
  const liveUp = (t) => reportOf({ nowMonoMs: t, livenessStatus: "READY" });
  live.observe({ report: liveUp(2_000), nowMonoMs: 2_000 });
  const early = live.observe({ report: liveUp(4_999), nowMonoMs: 4_999 });
  assert.equal(early.cleared.length, 0);
  const cleared = live.observe({ report: liveUp(5_000), nowMonoMs: 5_000 });
  assert.equal(cleared.cleared.some((e) => e.ruleId === "liveness_not_ready"), true);

  const st = createAgentDiagWiring(cfg);
  const stDown = (t) => reportOf({ nowMonoMs: t, staticStatus: "NOT_READY" });
  st.observe({ report: stDown(0), nowMonoMs: 0 });
  const stFire = st.observe({ report: stDown(1_000), nowMonoMs: 1_000 });
  assert.equal(stFire.fired.some((e) => e.ruleId === "static_not_ready"), true);
  const stUp = (t) => reportOf({ nowMonoMs: t, staticStatus: "READY" });
  st.observe({ report: stUp(2_000), nowMonoMs: 2_000 });
  const stClear = st.observe({ report: stUp(5_000), nowMonoMs: 5_000 });
  assert.equal(stClear.cleared.some((e) => e.ruleId === "static_not_ready"), true);

  const eg = createAgentDiagWiring(cfg);
  const egDown = (t) => reportOf({ nowMonoMs: t, sessionReady: false });
  eg.observe({ report: egDown(0), nowMonoMs: 0 });
  const egFire = eg.observe({ report: egDown(1_000), nowMonoMs: 1_000 });
  assert.equal(egFire.fired.some((e) => e.ruleId === "path_not_ready:egress"), true);
  const egUp = (t) => reportOf({ nowMonoMs: t, sessionReady: true });
  eg.observe({ report: egUp(2_000), nowMonoMs: 2_000 });
  const egClear = eg.observe({ report: egUp(5_000), nowMonoMs: 5_000 });
  assert.equal(egClear.cleared.some((e) => e.ruleId === "path_not_ready:egress"), true);

  const ready = createAgentDiagWiring(cfg);
  const allReady = (t) => reportOf({ nowMonoMs: t, dnsReady: true });
  stepThrough(ready, allReady, [0, 1_000, 5_000, 10_000]);
  assert.equal(ready.events().length, 0);

  const fixture = createAgentDiagWiring(cfg);
  const fx = (t) => reportOf({ nowMonoMs: t, livenessStatus: "NOT_READY", evidenceClass: "FIXTURE_ONLY" });
  stepThrough(fixture, fx, [0, 1_000, 5_000]);
  assert.equal(fixture.events().length, 0);
  console.log(JSON.stringify({ wiredPositives: 3, wiredNegatives: 2 }));
});

test("PR011-wire: path-class alerts are now wired; e2e_healthy and probes stay unwired", () => {
  assert.deepEqual([...WIRED_ALERT_RULE_IDS], [
    "liveness_not_ready",
    "static_not_ready",
    "path_not_ready:egress",
    "path_not_ready:dns",
    "path_not_ready:service_behind_nat",
  ]);
  assert.equal(WIRED_ALERT_RULE_IDS.includes("e2e_healthy"), false);
  const w = createAgentDiagWiring(enabledConfig());
  const bad = (t) => reportOf({ nowMonoMs: t, sessionReady: false, dnsReady: false, livenessStatus: "READY" });
  stepThrough(w, bad, [0, 1_000, 5_000, 10_000, 20_000]);
  const ids = w.events().map((e) => e.ruleId);
  assert.ok(ids.includes("path_not_ready:dns"));
  assert.ok(ids.includes("path_not_ready:service_behind_nat"));
  assert.ok(ids.includes("path_not_ready:egress"));
  assert.equal(ids.some((id) => id === "e2e_healthy"), false);
  assert.equal(ids.some((id) => id === "probe_unknown"), false);
  assert.equal(ids.some((id) => id === "probe_invalid"), false);
  console.log(JSON.stringify({ pathAlertsEmitted: [...new Set(ids.filter((id) => String(id).startsWith("path_not_ready:")))] }));
});

test("PR011-wire: records do not contain supplied secrets", () => {
  const secret = "super-secret-token-xyz";
  const w = createAgentDiagWiring(enabledConfig());
  const down = (t) => reportOf({ nowMonoMs: t, livenessStatus: "NOT_READY" });
  w.observe({ report: down(0), nowMonoMs: 0, tokens: [secret], observedAtWall: `wall ${secret}` });
  w.observe({ report: down(1_000), nowMonoMs: 1_000, tokens: [secret], observedAtWall: `wall ${secret}` });
  const dumped = JSON.stringify(w.events());
  assert.equal(dumped.includes(secret), false);
  assert.ok(w.events().length > 0);
  assert.ok(w.events().every((e) => e.schema === "lexis-diag-synth/v1"));
});

test("PR011-wire: observe swallows evaluation errors and does not throw", () => {
  const w = createAgentDiagWiring(enabledConfig());
  const nasty = new Proxy({}, { get() { throw new Error("boom-should-not-escape"); } });
  assert.doesNotThrow(() => w.observe({ report: nasty, nowMonoMs: 0 }));
  const out = w.observe({ report: nasty, nowMonoMs: 1_000 });
  assert.equal(out.error, true);
  assert.equal(out.fired.length, 0);
  assert.equal(w.events().length, 0);
});

test("PR011-wire: agent source is a minimal hook; no /ready self-fetch; auth/health/metrics unchanged", () => {
  const src = readFileSync(AGENT, "utf8");
  assert.ok(src.includes('import { createAgentDiagWiring } from "../../scripts/lexis-diag-synth.mjs"'));
  assert.ok(src.includes("const diagWiring = createAgentDiagWiring(config)"));
  assert.ok(src.includes("diagWiring.observe({ report, nowMonoMs, tokens: token ? [token] : [] })"));
  assert.ok(src.includes("Inner catch so wiring faults cannot turn this handler into fail-closed 500"));
  const readyIdx = src.indexOf('url.pathname === "/ready"');
  const observeIdx = src.indexOf("diagWiring.observe");
  const writeIdx = src.indexOf("res.writeHead(payload.status");
  assert.ok(readyIdx > 0 && observeIdx > readyIdx && writeIdx > observeIdx);
  assert.ok(src.includes('pathname === "/health"'));
  assert.ok(src.includes('pathname === "/metrics"'));
  assert.ok(src.includes("metricsAllowed(config, req, url)"));
  const hookRegion = src.slice(src.indexOf("const payload = httpReadyPayload(report)"), writeIdx);
  assert.equal(/fetch\s*\(/.test(hookRegion), false);
  assert.equal(/http\.request/.test(hookRegion), false);
  assert.equal(/httpReadyPayload/.test(src) && src.includes("buildInProcessSnapshot(facts, nowMonoMs)"), true);
});

test("PR011-wire: unfiltered createAlertEngine still emits path rules (no regression)", () => {
  const engine = createAlertEngine({ enabled: true, alertsEnabled: true, fireHoldMs: 1_000, clearHoldMs: 3_000 });
  const down = (t) => reportOf({ nowMonoMs: t, sessionReady: false, dnsReady: false });
  engine.step({ report: down(0), nowMonoMs: 0 });
  const fired = engine.step({ report: down(1_000), nowMonoMs: 1_000 });
  const ids = fired.fired.map((e) => e.ruleId);
  assert.ok(ids.includes("path_not_ready:egress"));
  assert.ok(ids.includes("path_not_ready:dns"));
});
