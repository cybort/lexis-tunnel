/**
 * PR-011 path-class wiring tests (R14-O1, synthetic harness only).
 * No agent main, no bind/connect/DNS, no real config, no notifications.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildInProcessSnapshot, evaluateReadiness } from "./lexis-readiness.mjs";
import {
  createAgentDiagWiring,
  diagWiringIntent,
  WIRED_ALERT_RULE_IDS,
} from "./lexis-diag-synth.mjs";

const TTL = 30_000;
const FIRE = 1_000;
const CLEAR = 3_000;

function enabledConfig(over = {}) {
  return {
    diag: {
      enabled: true,
      alerts: {
        enabled: true,
        localReceiver: "memory",
        fireHoldMs: FIRE,
        clearHoldMs: CLEAR,
        ...(over.alerts || {}),
      },
    },
  };
}

function producerStamps(t) {
  return {
    static: {
      status: "READY",
      reasonCode: "config_loaded",
      observedAtMonoMs: t,
      expiresAtMonoMs: t + TTL,
      ownerGeneration: 1,
      generation: 1,
    },
    session: {
      observedAtMonoMs: t,
      expiresAtMonoMs: t + TTL,
      ownerGeneration: 1,
      generation: 1,
    },
  };
}

function goodFacts(over = {}, t = 0) {
  return {
    ownerGeneration: 1,
    role: "edge",
    mode: "system-forward",
    platform: "linux",
    heartbeatSec: 15,
    heartbeatValidated: true,
    listenerCount: 1,
    takeoverApplied: true,
    requiredPeersDefined: true,
    requiredPeersAllEstablished: true,
    requiredPeersAnyMissing: false,
    outboundEstablishedCount: 1,
    inboundEstablishedCount: 1,
    dnsListening: true,
    dnsHijacked: true,
    producer: producerStamps(t),
    ...over,
    producer: over.producer || producerStamps(t),
  };
}

function reportFromFacts(over = {}, t = 0) {
  const facts = goodFacts(over, t);
  return evaluateReadiness({ ...buildInProcessSnapshot(facts, t), nowMonoMs: t });
}

function stampedLeaf(status, reasonCode, t, extra = {}) {
  return {
    applicability: "required",
    status,
    reasonCode,
    source: "in_process",
    observedAtMonoMs: t,
    expiresAtMonoMs: t + TTL,
    ownerGeneration: 1,
    generation: 1,
    ...extra,
  };
}

function reportWithOverride(over = {}, t = 0, patch = {}) {
  const snap = buildInProcessSnapshot(goodFacts(over, t), t);
  if (patch.session) snap.session = { ...snap.session, ...patch.session };
  if (patch.datapath) {
    snap.datapath = { ...snap.datapath };
    for (const [k, v] of Object.entries(patch.datapath)) {
      snap.datapath[k] = { ...snap.datapath[k], ...v };
    }
  }
  if (patch.reachability) snap.reachability = { ...snap.reachability, ...patch.reachability };
  if (patch.evidenceClass) snap.evidenceClass = patch.evidenceClass;
  return evaluateReadiness({ ...snap, nowMonoMs: t });
}

const STATES = [
  {
    name: "listeners_missing",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportFromFacts({ listenerFailedCount: 1 }, t),
    up: (t) => reportFromFacts({}, t),
  },
  {
    name: "session_disconnected",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportFromFacts({
      requiredPeersAllEstablished: false,
      requiredPeersAnyMissing: true,
      outboundEstablishedCount: 1,
    }, t),
    up: (t) => reportFromFacts({}, t),
  },
  {
    name: "session_never_started",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportFromFacts({ role: "gate", inboundEstablishedCount: 0, outboundEstablishedCount: 0 }, t),
    up: (t) => reportFromFacts({ role: "gate", inboundEstablishedCount: 1, outboundEstablishedCount: 0 }, t),
  },
  {
    name: "session_closed",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportWithOverride({}, t, { session: stampedLeaf("NOT_READY", "session_closed", t) }),
    up: (t) => reportFromFacts({}, t),
  },
  {
    name: "takeover_refused",
    ruleId: "path_not_ready:service_behind_nat",
    // windows: dns is not in mode, isolate NAT takeover from dns_refused_with_takeover
    down: (t) => reportFromFacts({ platform: "windows", takeoverApplied: false, takeoverRefused: true }, t),
    up: (t) => reportFromFacts({ platform: "windows", takeoverApplied: true }, t),
  },
  {
    name: "takeover_no_transparent_entry",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportFromFacts({
      platform: "windows",
      takeoverApplied: false,
      takeoverNoTransparentEntry: true,
    }, t),
    up: (t) => reportFromFacts({ platform: "windows", takeoverApplied: true }, t),
  },
  {
    name: "takeover_closed",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportWithOverride({ platform: "windows" }, t, {
      datapath: { takeover: stampedLeaf("NOT_READY", "takeover_closed", t) },
    }),
    up: (t) => reportFromFacts({ platform: "windows" }, t),
  },
  {
    name: "wintun_official_assets_missing",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportWithOverride({ platform: "windows" }, t, {
      datapath: { windowsWintun: stampedLeaf("NOT_READY", "wintun_official_assets_missing", t) },
    }),
    up: (t) => reportFromFacts({ platform: "windows" }, t),
  },
  {
    name: "android_vpn_not_ready_explicit_not_ready",
    ruleId: "path_not_ready:service_behind_nat",
    down: (t) => reportWithOverride({ platform: "android" }, t, {
      datapath: { androidVpn: stampedLeaf("NOT_READY", "android_vpn_not_ready", t) },
    }),
    up: (t) => reportFromFacts({ platform: "android" }, t),
  },
  {
    name: "dns_not_hijacked",
    ruleId: "path_not_ready:dns",
    down: (t) => reportFromFacts({ dnsListening: true, dnsHijacked: false }, t),
    up: (t) => reportFromFacts({ dnsListening: true, dnsHijacked: true }, t),
  },
  {
    name: "dns_refused_with_takeover",
    ruleId: "path_not_ready:dns",
    down: (t) => reportFromFacts({ takeoverApplied: false, takeoverRefused: true }, t),
    up: (t) => reportFromFacts({ takeoverApplied: true, dnsListening: true, dnsHijacked: true }, t),
  },
  {
    name: "egress_session_outbound",
    ruleId: "path_not_ready:egress",
    down: (t) => reportFromFacts({
      requiredPeersAllEstablished: false,
      requiredPeersAnyMissing: true,
      outboundEstablishedCount: 0,
    }, t),
    up: (t) => reportFromFacts({}, t),
  },
];

const OFF_CFGS = [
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

test("PR011-path: allowlist includes path-class rules and excludes e2e_healthy", () => {
  assert.deepEqual([...WIRED_ALERT_RULE_IDS], [
    "liveness_not_ready",
    "static_not_ready",
    "path_not_ready:egress",
    "path_not_ready:dns",
    "path_not_ready:service_behind_nat",
  ]);
  assert.equal(WIRED_ALERT_RULE_IDS.includes("e2e_healthy"), false);
  assert.equal(WIRED_ALERT_RULE_IDS.includes("probe_unknown"), false);
  assert.equal(WIRED_ALERT_RULE_IDS.includes("probe_invalid"), false);
});

test("PR011-path: default-off is zero events for every CONTRACT NOT_READY state", () => {
  let cases = 0;
  for (const cfg of OFF_CFGS) {
    assert.equal(diagWiringIntent(cfg).enabled, false, JSON.stringify(cfg));
    for (const st of STATES) {
      const w = createAgentDiagWiring(cfg);
      assert.equal(w.enabled, false);
      for (const t of [0, FIRE, FIRE + CLEAR, 10_000, 20_000]) {
        w.observe({ report: st.down(t), nowMonoMs: t });
      }
      assert.equal(w.events().length, 0, `${JSON.stringify(cfg)} ${st.name}`);
      assert.deepEqual(w.firing(), []);
      cases += 1;
    }
  }
  console.log(JSON.stringify({ defaultOffCases: OFF_CFGS.length, states: STATES.length, combinations: cases }));
});

for (const st of STATES) {
  test(`PR011-path: ${st.name} fires and clears ${st.ruleId}`, () => {
    const down0 = st.down(0);
    const reason = st.name === "android_vpn_not_ready_explicit_not_ready"
      ? "android_vpn_not_ready"
      : st.name;
    // Sanity: the down report actually carries the expected leaf reason where it is a leaf code.
    if (st.name === "dns_not_hijacked" || st.name === "dns_refused_with_takeover") {
      assert.equal(down0.datapath.dns.status, "NOT_READY");
      assert.equal(down0.datapath.dns.reasonCode, reason);
    } else if (st.name === "listeners_missing") {
      assert.equal(down0.datapath.listeners.status, "NOT_READY");
      assert.equal(down0.datapath.listeners.reasonCode, "listeners_missing");
    } else if (st.name.startsWith("session_")) {
      assert.equal(down0.session.status, "NOT_READY");
      assert.equal(down0.session.reasonCode, reason);
    } else if (st.name.startsWith("takeover_")) {
      assert.equal(down0.datapath.takeover.status, "NOT_READY");
      assert.equal(down0.datapath.takeover.reasonCode, reason);
    } else if (st.name === "wintun_official_assets_missing") {
      assert.equal(down0.datapath.windowsWintun.status, "NOT_READY");
      assert.equal(down0.datapath.windowsWintun.reasonCode, "wintun_official_assets_missing");
    } else if (st.name === "android_vpn_not_ready_explicit_not_ready") {
      assert.equal(down0.datapath.androidVpn.status, "NOT_READY");
      assert.equal(down0.datapath.androidVpn.reasonCode, "android_vpn_not_ready");
    }

    const w = createAgentDiagWiring(enabledConfig());
    const mid = w.observe({ report: st.down(0), nowMonoMs: 0 });
    assert.equal(mid.fired.length, 0, st.name);
    const fired = w.observe({ report: st.down(FIRE), nowMonoMs: FIRE });
    assert.equal(fired.fired.some((e) => e.ruleId === st.ruleId), true, st.name);
    assert.equal(w.events().some((e) => e.ruleId === "e2e_healthy"), false);
    const recoveredAt = FIRE + 1_000;
    w.observe({ report: st.up(recoveredAt), nowMonoMs: recoveredAt });
    const early = w.observe({ report: st.up(recoveredAt + CLEAR - 1), nowMonoMs: recoveredAt + CLEAR - 1 });
    assert.equal(early.cleared.some((e) => e.ruleId === st.ruleId), false, st.name);
    const cleared = w.observe({ report: st.up(recoveredAt + CLEAR), nowMonoMs: recoveredAt + CLEAR });
    assert.equal(cleared.cleared.some((e) => e.ruleId === st.ruleId), true, st.name);
    assert.equal(w.events().some((e) => e.ruleId === "e2e_healthy"), false);
  });
}

test("PR011-path: e2e_healthy is not wired even if a fixture marks reachability READY", () => {
  const w = createAgentDiagWiring(enabledConfig());
  const fx = (t) => reportWithOverride({}, t, {
    evidenceClass: "FIXTURE_ONLY",
    reachability: stampedLeaf("READY", "e2e_ok", t, { source: "fixture" }),
  });
  for (const t of [0, FIRE, FIRE + CLEAR, 10_000]) {
    w.observe({ report: fx(t), nowMonoMs: t });
  }
  const ids = w.events().map((e) => e.ruleId);
  assert.equal(ids.some((id) => id === "e2e_healthy"), false);
  // Fixture evidence is not a production emit path; zero events is acceptable.
  console.log(JSON.stringify({ fixtureEvents: ids }));
});

test("PR011-path: good snapshot holds zero path events when wiring is enabled", () => {
  const w = createAgentDiagWiring(enabledConfig());
  for (const plat of ["linux", "windows", "android"]) {
    const ww = createAgentDiagWiring(enabledConfig());
    const up = (t) => reportFromFacts({ platform: plat }, t);
    for (const t of [0, FIRE, FIRE + CLEAR, 10_000]) {
      ww.observe({ report: up(t), nowMonoMs: t });
    }
    assert.equal(ww.events().length, 0, plat);
  }
  for (const t of [0, FIRE, FIRE + CLEAR, 10_000]) {
    w.observe({ report: reportFromFacts({}, t), nowMonoMs: t });
  }
  assert.equal(w.events().length, 0);
});
