/**
 * PR-010 r6 B-layer static evidence and platform applicability tests.
 * In-memory / synthetic fixtures only. Does not read lexis.config.json or /root/.config/lexis.
 * No real server, bind, connect, DNS, takeover, unlock, or preflight.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import {
  buildInProcessSnapshot,
  evaluateReadiness,
  httpReadyPayload,
  computedApplicability,
} from "./lexis-readiness.mjs";
import { createProductionReadinessStore } from "./lexis-readiness-events.mjs";
import { classifyStaticConfig, syntheticStaticFixture, estimateTokenBits, formatStaticReloadLog } from "./lexis-readiness-static.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const AGENT = resolve(HERE, "../public/agent/lexis-agent.mjs");
function storeAt(now, over = {}) {
  const box = { now };
  const store = createProductionReadinessStore({
    ownerGeneration: 1,
    nowMonoMs: now,
    heartbeatSec: 15,
    heartbeatValidated: true,
    role: "edge",
    mode: "fixed-port",
    platform: "linux",
    clock: () => box.now,
    ...over,
  });
  return { store, box };
}

function reportOf(store, nowMonoMs, base = {}) {
  const facts = store.snapshotFacts({
    mode: "fixed-port",
    platform: "linux",
    heartbeatSec: 15,
    heartbeatValidated: true,
    ...base,
  });
  const snapshot = buildInProcessSnapshot(facts, nowMonoMs);
  return {
    facts,
    snapshot,
    report: evaluateReadiness({ ...snapshot, barriers: facts.barriers, nowMonoMs }),
  };
}

test("r6: classifyStaticConfig uses only in-memory fixtures and allowlisted reasons", () => {
  const good = syntheticStaticFixture();
  assert.equal(classifyStaticConfig(good).ok, true);
  assert.equal(classifyStaticConfig(good).status, "READY");
  assert.equal(classifyStaticConfig(good).reasonCode, "config_loaded");
  assert.ok(estimateTokenBits(good.link.token) >= 128);
  assert.equal(classifyStaticConfig(null).reasonCode, "config_reload_failed");
  assert.equal(classifyStaticConfig({}).reasonCode, "config_version_invalid");
  assert.equal(classifyStaticConfig(syntheticStaticFixture({ version: 2 })).reasonCode, "config_version_invalid");
  assert.equal(classifyStaticConfig(syntheticStaticFixture({ role: "hub" })).reasonCode, "role_missing");
  assert.equal(classifyStaticConfig(syntheticStaticFixture({ link: { token: "short" } })).reasonCode, "config_token_insufficient");
  const hb = classifyStaticConfig(syntheticStaticFixture({ heartbeatSec: 3 }));
  assert.equal(hb.reasonCode, "static_evidence_missing");
  assert.equal(hb.status, "UNKNOWN");
  assert.equal(hb.ok, true);

  const dumped = JSON.stringify(classifyStaticConfig(good));
  assert.equal(dumped.includes("lexis.config.json"), false);
  assert.equal(dumped.includes("/root/.config"), false);
  assert.equal(dumped.includes(good.link.token), false);
});

test("r6: hot-reload failure is NOT_READY with allowlisted reason and does not keep old READY", () => {
  const { store, box } = storeAt(1_000);
  const result = classifyStaticConfig(syntheticStaticFixture());
  store.observeStatic(result);
  const first = reportOf(store, box.now);
  assert.equal(first.snapshot.static.status, "READY");
  assert.equal(first.snapshot.static.reasonCode, "config_loaded");
  assert.equal(first.snapshot.static.observedAtMonoMs, 1_000);
  const oldStatic = { ...first.snapshot.static };

  box.now = 2_000;
  store.noteStaticFailed("role_missing");
  const after = reportOf(store, box.now);
  assert.equal(after.snapshot.static.status, "NOT_READY");
  assert.equal(after.snapshot.static.reasonCode, "role_missing");
  assert.equal(after.report.static.status, "NOT_READY");
  assert.equal(after.report.static.reasonCode, "role_missing");
  assert.ok(after.facts.barriers.static);
  const replayed = evaluateReadiness({
    ...after.snapshot,
    static: oldStatic,
    barriers: after.facts.barriers,
    nowMonoMs: box.now,
  });
  assert.equal(replayed.static.status, "UNKNOWN");
  assert.equal(replayed.static.reasonCode, "generation_retired");
  assert.equal(httpReadyPayload(after.report).status, 503);
  const body = JSON.stringify(httpReadyPayload(after.report).body);
  assert.equal(body.includes("lexis.config.json"), false);
  assert.equal(body.includes("/root/.config"), false);
});

test("r6: GET / snapshotFacts does not load config or renew B times", () => {
  const { store, box } = storeAt(1_000);
  store.observeStatic(classifyStaticConfig(syntheticStaticFixture()));
  const first = reportOf(store, box.now);
  box.now = 8_000;
  const second = reportOf(store, box.now);
  assert.equal(second.snapshot.static.observedAtMonoMs, 1_000);
  assert.equal(second.snapshot.static.expiresAtMonoMs, 31_000);
  assert.equal(second.snapshot.static.status, "READY");
  assert.equal(second.snapshot.nowMonoMs, 8_000);
  assert.equal(second.snapshot.liveness.observedAtMonoMs, 8_000);
  const src = readFileSync(AGENT, "utf8");
  const readyIdx = src.indexOf('pathname === "/ready"');
  const metricsIdx = src.indexOf('pathname === "/metrics"');
  assert.ok(readyIdx > 0 && metricsIdx > readyIdx);
  const readyBlock = src.slice(readyIdx, metricsIdx);
  assert.equal(readyBlock.includes("loadConfig("), false);
  assert.equal(readyBlock.includes("unlockIdentity("), false);
  assert.equal(readyBlock.includes("preflight"), false);
  assert.ok(readyBlock.includes("snapshotFacts("));
});

test("r6: changeOwner rebuilds B under the new owner; old leaf is cross_owner", () => {
  const { store, box } = storeAt(1_000);
  store.observeStatic(classifyStaticConfig(syntheticStaticFixture()));
  const first = reportOf(store, box.now);
  const oldStatic = { ...first.snapshot.static };
  box.now = 2_000;
  store.changeOwner(2);
  const after = reportOf(store, box.now);
  assert.equal(after.snapshot.ownerGeneration, 2);
  assert.equal(after.snapshot.static.status, "READY");
  assert.equal(after.snapshot.static.reasonCode, "config_loaded");
  assert.equal(after.snapshot.static.ownerGeneration, 2);
  assert.equal(after.snapshot.static.observedAtMonoMs, 2_000);
  const replayed = evaluateReadiness({
    ...after.snapshot,
    static: oldStatic,
    barriers: after.facts.barriers,
    nowMonoMs: box.now,
  });
  assert.equal(replayed.static.status, "UNKNOWN");
  assert.equal(replayed.static.reasonCode, "cross_owner");
});

test("r6: platform × mode matrix — N/A vs required UNKNOWN; N/A cannot be READY", () => {
  const rows = [
    { platform: "linux", mode: "fixed-port", takeover: "not_applicable", dns: "not_applicable", windowsWintun: "not_applicable", androidVpn: "not_applicable" },
    { platform: "linux", mode: "system-forward", takeover: "required", dns: "required", windowsWintun: "not_applicable", androidVpn: "not_applicable" },
    { platform: "windows", mode: "fixed-port", takeover: "not_applicable", dns: "not_applicable", windowsWintun: "not_applicable", androidVpn: "not_applicable" },
    { platform: "windows", mode: "system-forward", takeover: "required", dns: "not_applicable", windowsWintun: "required", androidVpn: "not_applicable" },
    { platform: "android", mode: "fixed-port", takeover: "not_applicable", dns: "not_applicable", windowsWintun: "not_applicable", androidVpn: "not_applicable" },
    { platform: "android", mode: "system-forward", takeover: "required", dns: "not_applicable", windowsWintun: "not_applicable", androidVpn: "required" },
    { platform: "unknown", mode: "system-forward", takeover: "required", dns: "not_applicable", windowsWintun: "not_applicable", androidVpn: "not_applicable" },
  ];
  for (const row of rows) {
    const ctx = { role: "edge", mode: row.mode, platform: row.platform };
    for (const kind of ["takeover", "dns", "windowsWintun", "androidVpn"]) {
      assert.equal(computedApplicability(kind, ctx), row[kind], `${row.platform}/${row.mode}/${kind}`);
    }
    const snap = buildInProcessSnapshot(
      { ownerGeneration: 1, role: "edge", mode: row.mode, platform: row.platform, heartbeatSec: 15, heartbeatValidated: true },
      1_000,
    );
    const report = evaluateReadiness({ ...snap, nowMonoMs: 1_000 });
    if (row.windowsWintun === "required") {
      assert.equal(report.datapath.windowsWintun.applicability, "required");
      assert.equal(report.datapath.windowsWintun.status, "UNKNOWN");
      assert.equal(report.datapath.windowsWintun.reasonCode, "wintun_unverified_not_run");
      assert.notEqual(report.datapath.windowsWintun.applicability, "not_applicable");
    } else {
      assert.equal(report.datapath.windowsWintun.applicability, "not_applicable");
      assert.notEqual(report.datapath.windowsWintun.status, "READY");
    }
    if (row.androidVpn === "required") {
      assert.equal(report.datapath.androidVpn.applicability, "required");
      assert.equal(report.datapath.androidVpn.status, "UNKNOWN");
      assert.equal(report.datapath.androidVpn.reasonCode, "android_vpn_not_ready");
    } else {
      assert.equal(report.datapath.androidVpn.applicability, "not_applicable");
      assert.notEqual(report.datapath.androidVpn.status, "READY");
    }
    assert.equal(report.aggregate.ready, false);
  }

  const naReady = evaluateReadiness(
    buildInProcessSnapshot(
      {
        ownerGeneration: 1,
        role: "edge",
        mode: "fixed-port",
        platform: "windows",
        heartbeatSec: 15,
        heartbeatValidated: true,
        producer: {
          windowsWintun: {
            status: "READY",
            reasonCode: "listeners_bound",
            observedAtMonoMs: 1_000,
            expiresAtMonoMs: 31_000,
            ownerGeneration: 1,
            generation: 1,
          },
        },
      },
      1_000,
    ),
  );
  assert.equal(naReady.datapath.windowsWintun.applicability, "not_applicable");
  assert.notEqual(naReady.datapath.windowsWintun.status, "READY");
});

test("r6: agent wires static recording at start and reload; auth/health/metrics markers unchanged", () => {
  const src = readFileSync(AGENT, "utf8");
  assert.ok(src.includes("classifyStaticConfig"));
  assert.ok(src.includes("recordStaticFromConfig"));
  assert.ok(src.includes("readinessStore.observeStatic"));
  assert.ok(src.includes("readinessStore.noteStaticFailed"));
  assert.ok(src.includes('pathname === "/health"'));
  assert.ok(src.includes('pathname === "/metrics"'));
  assert.ok(src.includes("metricsAllowed(config, req, url)"));
});


test("r7 F1: default or out-of-range heartbeat is B UNKNOWN, not NOT_READY; aggregate is not NOT_READY because of B", () => {
  const missing = classifyStaticConfig(syntheticStaticFixture({ heartbeatSec: undefined }));
  assert.equal(missing.status, "UNKNOWN");
  assert.equal(missing.reasonCode, "static_evidence_missing");
  assert.equal(missing.ok, true);
  const high = classifyStaticConfig(syntheticStaticFixture({ heartbeatSec: 300 }));
  assert.equal(high.status, "UNKNOWN");
  assert.equal(high.reasonCode, "static_evidence_missing");
  assert.equal(high.ok, true);
  const hard = classifyStaticConfig(syntheticStaticFixture({ role: "hub" }));
  assert.equal(hard.status, "NOT_READY");
  assert.equal(hard.ok, false);

  for (const rec of [missing, high]) {
    const { store, box } = storeAt(1_000);
    store.observeStatic(rec);
    const after = reportOf(store, box.now);
    assert.equal(after.snapshot.static.status, "UNKNOWN");
    assert.equal(after.snapshot.static.reasonCode, "static_evidence_missing");
    assert.equal(after.report.static.status, "UNKNOWN");
    assert.equal(after.report.static.reasonCode, "static_evidence_missing");
    assert.notEqual(after.report.static.status, "NOT_READY");
    assert.notEqual(after.report.aggregate.status, "NOT_READY");
    assert.notEqual(after.report.aggregate.reasonCode, "layer_not_ready");
    assert.equal(after.facts.barriers.static == null || after.facts.barriers.static.retiredThroughGeneration == null, true);
  }

  const { store, box } = storeAt(1_000);
  store.observeStatic(classifyStaticConfig(syntheticStaticFixture()));
  assert.equal(reportOf(store, box.now).snapshot.static.status, "READY");
  const retiredBefore = store.snapshotFacts().barriers?.static?.retiredThroughGeneration;
  box.now = 2_000;
  store.observeStatic(classifyStaticConfig(syntheticStaticFixture({ heartbeatSec: 300 })));
  const afterHb = reportOf(store, box.now);
  assert.equal(afterHb.snapshot.static.status, "UNKNOWN");
  assert.equal(afterHb.snapshot.static.reasonCode, "static_evidence_missing");
  assert.equal(store.snapshotFacts().barriers?.static?.retiredThroughGeneration, retiredBefore);
});

test("r7 F2: hot-reload failure then success is READY with generation above watermark; replay still retired", () => {
  const { store, box } = storeAt(1_000);
  store.observeStatic(classifyStaticConfig(syntheticStaticFixture()));
  const first = reportOf(store, box.now);
  assert.equal(first.snapshot.static.status, "READY");
  const firstGen = first.snapshot.static.generation;
  assert.ok(Number.isSafeInteger(firstGen) && firstGen >= 1);

  box.now = 2_000;
  store.noteStaticFailed("config_reload_failed");
  const failed = reportOf(store, box.now);
  assert.equal(failed.snapshot.static.status, "NOT_READY");
  assert.equal(failed.snapshot.static.reasonCode, "config_reload_failed");
  const through = failed.facts.barriers.static.retiredThroughGeneration;
  assert.ok(Number.isSafeInteger(through));
  assert.ok(through >= firstGen);
  const failedStatic = { ...failed.snapshot.static };

  box.now = 3_000;
  store.observeStatic(classifyStaticConfig(syntheticStaticFixture()));
  const recovered = reportOf(store, box.now);
  assert.equal(recovered.snapshot.static.status, "READY");
  assert.equal(recovered.snapshot.static.reasonCode, "config_loaded");
  assert.ok(recovered.snapshot.static.generation > through);
  assert.ok(recovered.snapshot.static.generation > failed.snapshot.static.generation);

  const replayFailedReady = evaluateReadiness({
    ...recovered.snapshot,
    static: first.snapshot.static,
    barriers: recovered.facts.barriers,
    nowMonoMs: box.now,
  });
  assert.equal(replayFailedReady.static.status, "UNKNOWN");
  assert.equal(replayFailedReady.static.reasonCode, "generation_retired");

  for (let i = 0; i < 3; i++) {
    box.now += 1_000;
    store.noteStaticFailed("role_missing");
    const mid = reportOf(store, box.now);
    assert.equal(mid.snapshot.static.status, "NOT_READY");
    assert.equal(mid.snapshot.static.reasonCode, "role_missing");
    const midThrough = mid.facts.barriers.static.retiredThroughGeneration;
    box.now += 1_000;
    store.observeStatic(classifyStaticConfig(syntheticStaticFixture()));
    const ok = reportOf(store, box.now);
    assert.equal(ok.snapshot.static.status, "READY");
    assert.equal(ok.snapshot.static.reasonCode, "config_loaded");
    assert.ok(ok.snapshot.static.generation > midThrough);
  }

  const last = reportOf(store, box.now);
  const replayOld = evaluateReadiness({
    ...last.snapshot,
    static: first.snapshot.static,
    barriers: last.facts.barriers,
    nowMonoMs: box.now,
  });
  assert.equal(replayOld.static.status, "UNKNOWN");
  assert.equal(replayOld.static.reasonCode, "generation_retired");
  // Old READY replay is generation_retired (above). An earlier close leaf stays NOT_READY (r7 P3 tighten).
  const replayFailed = evaluateReadiness({
    ...last.snapshot,
    static: failedStatic,
    barriers: last.facts.barriers,
    nowMonoMs: box.now,
  });
  assert.equal(replayFailed.static.status, "NOT_READY");
  assert.equal(replayFailed.static.reasonCode, "config_reload_failed");
});

test("r7 F3: agent /ready platform mapping includes android; no APK expansion", () => {
  const src = readFileSync(AGENT, "utf8");
  assert.ok(src.includes("function readinessPlatform()"));
  assert.ok(src.includes('if (plat === "android") return "android";'));
  const readyIdx = src.indexOf('pathname === "/ready"');
  const metricsIdx = src.indexOf('pathname === "/metrics"');
  assert.ok(readyIdx > 0 && metricsIdx > readyIdx);
  const readyBlock = src.slice(readyIdx, metricsIdx);
  assert.ok(readyBlock.includes("readinessPlatform()"));
  assert.equal(readyBlock.includes("LexisVpnService"), false);
  assert.equal(src.includes("recordStaticFromConfig"), true);
  const ctx = { role: "edge", mode: "system-forward", platform: "android" };
  assert.equal(computedApplicability("androidVpn", ctx), "required");
});

test("r8 R7-G1: real JSON.parse logs drop engine snippets and token substrings; store and /ready stay allowlisted", () => {
  const token = "Zq9W7kPm2hL4nVb8cR5dFg6sHq";
  function realParseError(raw) {
    try {
      JSON.parse(raw);
    } catch (err) {
      assert.equal(err.name, "SyntaxError");
      return err;
    }
    assert.fail("expected JSON.parse to throw");
  }
  function assertSafeReloadLog(text, secret) {
    assert.equal(typeof text, "string");
    assert.equal(text.includes("..."), false);
    assert.equal(/Unexpected token/.test(text), false);
    assert.ok(text.startsWith("lexis.config.json JSON 语法错误"));
    for (let i = 0; i + 4 <= secret.length; i++) {
      const piece = secret.slice(i, i + 4);
      assert.equal(text.includes(piece), false, piece);
    }
  }

  const cases = {
    unquoted_token: `{"version":1,"link":{"token":${token}}}`,
    token_then_NaN: `{"version":1,"link":{"token":"${token}"}NaN}`,
    role_unquoted: `{"version":1,"role":edge,"link":{"token":"${token}"}}`,
    bom: `\uFEFF{"version":1,"link":{"token":"${token}"}}`,
    whole_file_token: token,
    trailing_extra: `{"version":1,"link":{"token":"${token}"}} leftover`,
  };
  for (const [name, raw] of Object.entries(cases)) {
    const err = realParseError(raw);
    assertSafeReloadLog(formatStaticReloadLog(err), token);
    assertSafeReloadLog(formatStaticReloadLog(err, [token]), token);
  }
  const withPos = formatStaticReloadLog(realParseError(cases.token_then_NaN));
  assert.match(withPos, /position \d+ \(line \d+ column \d+\)/);

  const version = formatStaticReloadLog(new Error("lexis.config.json 版本不是 1"));
  assert.equal(version, "lexis.config.json 版本不是 1");
  const role = formatStaticReloadLog(new Error("角色必须写成 edge 或 gate。缺省不再当成边缘。"));
  assert.equal(role, "角色必须写成 edge 或 gate。缺省不再当成边缘。");

  const missing = formatStaticReloadLog(new Error("ENOENT: no such file or directory, open '/tmp/lexis-synthetic-no-such/lexis.config.json'"));
  assert.equal(missing, "ENOENT: no such file or directory, open 'lexis.config.json'");
  assert.equal(missing.includes("/tmp/"), false);
  assert.equal(missing.includes("lexis-synthetic-no-such"), false);

  const polluted = new Error("load failed");
  polluted.stack = "Error: load failed\n    at fake";
  polluted.token = token;
  polluted.config = { path: "/root/.config/lexis/lexis.config.json", link: { token } };
  const text = formatStaticReloadLog(polluted, [token]);
  assert.equal(text, "load failed");
  assert.equal(text.includes(token), false);
  assert.equal(text.includes("/root/.config"), false);
  assert.equal(text.includes("at fake"), false);
  const near = formatStaticReloadLog(new Error(`load failed near ${token}`), [token]);
  assert.equal(near, "load failed near [redacted]");
  assert.equal(near.includes("..."), false);
  for (let i = 0; i + 4 <= token.length; i++) assert.equal(near.includes(token.slice(i, i + 4)), false);

  const src = readFileSync(AGENT, "utf8");
  assert.ok(src.includes("formatStaticReloadLog(err, reloadLogTokens(activeConfig, next))"));
  assert.ok(src.includes("function reloadLogTokens"));
  assert.equal(src.includes('throw new Error("config_reload_failed")'), false);
  assert.equal(src.includes('throw new Error("role_missing")'), false);

  const { store, box } = storeAt(1_000);
  store.observeStatic(classifyStaticConfig(syntheticStaticFixture()));
  box.now = 2_000;
  store.noteStaticFailed("config_reload_failed");
  const after = reportOf(store, box.now);
  const body = JSON.stringify(httpReadyPayload(after.report).body);
  assert.equal(after.report.static.reasonCode, "config_reload_failed");
  assert.equal(body.includes("Unexpected token"), false);
  assert.equal(body.includes("版本不是 1"), false);
  assert.equal(body.includes(token), false);
  assert.equal(body.includes("..."), false);
  assert.equal(JSON.stringify(store.events()).includes(token), false);
});
