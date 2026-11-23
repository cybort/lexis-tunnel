/**
 * PR-011 diagnostic/alert synth tests. In-memory fixtures only.
 * Does not bind, connect, DNS, fetch, start the agent, or send notifications.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import {
  classifyPaths,
  healthVerdict,
  classifyProbeOutcome,
  countProbeOutcomes,
  redactDiagText,
  sanitizeDiagEvent,
  createAlertEngine,
  createMemoryReceiver,
  staticImportSurvey,
  displayNameFromPath,
  capLimits,
  DEFAULT_LIMITS,
  DIAG_SCHEMA,
  INDEPENDENT_REACHABILITY_SOURCES,
  isIndependentReachabilitySource,
  isNonProductionReport,
  isNonProductionEvidenceClass,
  evaluateEvidence,
  expectedApplicability,
  isLegalReportContext,
  DIAG_ROLES,
  DIAG_MODES,
  DIAG_PLATFORMS,
  DIAG_LEAF_KINDS,
} from "./lexis-diag-synth.mjs";
import {
  computedApplicability,
  buildInProcessSnapshot,
  createMemoryProducer,
  evaluateReadiness,
  failClosedReport,
} from "./lexis-readiness.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SYNTH = resolve(HERE, "lexis-diag-synth.mjs");

function leaf(over = {}) {
  return {
    applicability: "required",
    status: "READY",
    reasonCode: "ok",
    source: "in_process",
    observedAtMonoMs: 1_000,
    expiresAtMonoMs: 31_000,
    ownerGeneration: 1,
    generation: 1,
    ...over,
  };
}

function reportOf(over = {}) {
  const dp = over.datapath || {};
  return {
    schema: "lexis-readiness/v1",
    evidenceClass: "IN_PROCESS",
    ownerGeneration: 1,
    role: "edge",
    mode: "system-forward",
    platform: "linux",
    reportAtMonoMs: 1_000,
    observedAtWall: "2026-11-22T04:00:00.000Z",
    liveness: leaf({ reasonCode: "process_handler_ok" }),
    static: leaf({ reasonCode: "config_loaded" }),
    session: leaf({
      reasonCode: "session_ready",
      outboundEstablishedCount: 1,
      outboundPendingCount: 0,
      inboundEstablishedCount: 1,
    }),
    datapath: {
      listeners: leaf({ reasonCode: "listeners_bound", count: 1, ...(dp.listeners || {}) }),
      takeover: leaf({ reasonCode: "takeover_ok", ...(dp.takeover || {}) }),
      dns: leaf({ reasonCode: "dns_ok", ...(dp.dns || {}) }),
      windowsWintun: leaf({ applicability: "not_applicable", status: "UNKNOWN", reasonCode: "windows_portproxy_is_fixed_port_baseline", ...(dp.windowsWintun || {}) }),
      androidVpn: leaf({ applicability: "not_applicable", status: "UNKNOWN", reasonCode: "android_vpn_not_requested", ...(dp.androidVpn || {}) }),
    },
    reachability: leaf({ status: "UNKNOWN", reasonCode: "NOT_RUN", source: "not_run", ...(over.reachability || {}) }),
    aggregate: { status: "UNKNOWN", ready: false, reasonCode: "reachability_unknown", ...(over.aggregate || {}) },
    ...omit(over, ["datapath", "reachability", "aggregate"]),
  };
}

function omit(obj, keys) {
  const out = { ...obj };
  for (const k of keys) delete out[k];
  return out;
}

function engine(over = {}) {
  return createAlertEngine({
    enabled: true,
    alertsEnabled: true,
    fireHoldMs: 1_000,
    clearHoldMs: 3_000,
    receiver: createMemoryReceiver(),
    ...over,
  });
}

test("r11: classifyPaths maps NAT-after-service / egress / DNS onto existing A-E fields", () => {
  const ok = classifyPaths(reportOf());
  assert.equal(ok.service_behind_nat.applicability, "required");
  assert.equal(ok.service_behind_nat.status, "READY");
  assert.deepEqual(ok.service_behind_nat.layers, ["C", "D"]);
  assert.equal(ok.egress.status, "READY");
  assert.deepEqual(ok.egress.layers, ["C"]);
  assert.equal(ok.dns.status, "READY");
  assert.deepEqual(ok.dns.layers, ["D"]);
  assert.equal(ok.liveness.layers[0], "A");
  assert.equal(ok.static.layers[0], "B");
  assert.equal(ok.reachability.layers[0], "E");

  const dnsDown = classifyPaths(reportOf({ datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready" } } }));
  assert.equal(dnsDown.dns.status, "NOT_READY");
  assert.equal(dnsDown.dns.reasonCode, "dns_not_ready");
  assert.equal(dnsDown.egress.status, "READY");

  const na = classifyPaths(
    reportOf({
      mode: "fixed-port",
      datapath: {
        dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode" },
        takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "mode_fixed_port" },
      },
    }),
  );
  assert.equal(na.dns.status, "not_applicable");
  assert.notEqual(na.dns.status, "READY");
});

test("r11: E UNKNOWN forbids a health conclusion even if A-D look READY", () => {
  const v = healthVerdict(reportOf());
  assert.equal(v.healthy, false);
  assert.equal(v.status, "UNKNOWN");
  assert.equal(v.reasonCode, "reachability_unknown");
  assert.equal(v.endToEndHealthAllowed, false);

  const eng = engine();
  let last;
  for (const t of [0, 1_000, 2_000, 5_000]) {
    last = eng.step({ report: reportOf(), nowMonoMs: t });
  }
  assert.equal(last.verdict.healthy, false);
  assert.equal(eng.firing().includes("e2e_healthy"), false);
  assert.equal(last.fired.some((e) => e.ruleId === "e2e_healthy"), false);
});

test("r11: missing response is UNKNOWN and is not counted as product performance failure", () => {
  assert.equal(classifyProbeOutcome({ kind: "timeout" }), "missing_response");
  assert.equal(classifyProbeOutcome({ probeClass: "missing_response" }), "missing_response");
  const counts = countProbeOutcomes([
    { probeClass: "missing_response" },
    { probeClass: "missing_response" },
    { probeClass: "observed_ok" },
  ]);
  assert.equal(counts.missing_response, 2);
  assert.equal(counts.observed_failure, 0);
  assert.equal(counts.observed_ok, 1);
});

test("r11: disconnect/redial failures are counted only as invalid probes", () => {
  assert.equal(classifyProbeOutcome({ kind: "redial_failed" }), "invalid_probe");
  assert.equal(classifyProbeOutcome({ reason: "disconnect" }), "invalid_probe");
  const counts = countProbeOutcomes([
    { probeClass: "invalid_probe" },
    { kind: "enetunreach" },
    { probeClass: "observed_failure" },
  ]);
  assert.equal(counts.invalid_probe, 2);
  assert.equal(counts.observed_failure, 1);
  assert.notEqual(counts.invalid_probe, counts.observed_failure);
});

test("r11: monotonic debounce and hysteresis; wall-clock jumps do not move trigger or clear", () => {
  const dnsFail = reportOf({ datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready" } } });
  const dnsOk = reportOf();
  const a = engine();
  const b = engine();

  const s0 = a.step({ report: dnsFail, nowMonoMs: 10_000, observedAtWall: "2020-01-01T00:00:00.000Z" });
  const t0 = b.step({ report: dnsFail, nowMonoMs: 10_000, observedAtWall: "2035-12-31T23:59:59.000Z" });
  assert.equal(s0.fired.length, 0);
  assert.equal(t0.fired.length, 0);

  const s1 = a.step({ report: dnsFail, nowMonoMs: 10_999, observedAtWall: "1999-06-01T00:00:00.000Z" });
  const t1 = b.step({ report: dnsFail, nowMonoMs: 10_999, observedAtWall: "2099-06-01T00:00:00.000Z" });
  assert.equal(s1.fired.length, 0);
  assert.equal(t1.fired.length, 0);

  const s2 = a.step({ report: dnsFail, nowMonoMs: 11_000, observedAtWall: "1970-01-01T00:00:00.000Z" });
  const t2 = b.step({ report: dnsFail, nowMonoMs: 11_000, observedAtWall: "2100-01-01T00:00:00.000Z" });
  assert.equal(s2.fired.length, 1);
  assert.equal(t2.fired.length, 1);
  assert.equal(s2.fired[0].ruleId, "path_not_ready:dns");
  assert.equal(t2.fired[0].ruleId, "path_not_ready:dns");
  assert.equal(s2.fired[0].atMonoMs, 11_000);
  assert.equal(t2.fired[0].atMonoMs, 11_000);
  assert.equal(s2.fired[0].observedAtWall, "1970-01-01T00:00:00.000Z");
  assert.equal(t2.fired[0].observedAtWall, "2100-01-01T00:00:00.000Z");

  const s3 = a.step({ report: dnsOk, nowMonoMs: 12_000, observedAtWall: "1900-01-01T00:00:00.000Z" });
  assert.equal(s3.cleared.length, 0);
  const s4 = a.step({ report: dnsOk, nowMonoMs: 14_999, observedAtWall: "2500-01-01T00:00:00.000Z" });
  assert.equal(s4.cleared.length, 0);
  const s5 = a.step({ report: dnsOk, nowMonoMs: 15_000, observedAtWall: "2000-01-01T00:00:00.000Z" });
  assert.equal(s5.cleared.length, 1);
  assert.equal(s5.cleared[0].ruleId, "path_not_ready:dns");
  assert.equal(s5.cleared[0].atMonoMs, 15_000);
  assert.equal(a.firing().includes("path_not_ready:dns"), false);
});

test("r11: UNKNOWN path status does not fire path_not_ready and does not clear a firing alert", () => {
  const dnsFail = reportOf({ datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready" } } });
  const dnsUnknown = reportOf({ datapath: { dns: { status: "UNKNOWN", reasonCode: "dns_unknown" } } });
  const eng = engine();
  eng.step({ report: dnsFail, nowMonoMs: 0 });
  eng.step({ report: dnsFail, nowMonoMs: 1_000 });
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);
  const mid = eng.step({ report: dnsUnknown, nowMonoMs: 2_000 });
  assert.equal(mid.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);
  eng.step({ report: dnsUnknown, nowMonoMs: 10_000 });
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);
});

test("r11: redaction drops token substrings, payloads, raw peer keys, and paths with spaces or non-ASCII", () => {
  const token = "Zq9W7kPm2hL4nVb8cR5dFg6sHq";
  const peer = "raw-peer-KEY-zz9Q";
  const spaced = "/tmp/my dir/用户 data/lexis.config.json";
  const nonAscii = "/var/synthetic/配置目录/lexis.config.json";
  const win = "C:\\Users\\alice data\\lexis\\lexis.config.json";

  const spacedLog = redactDiagText(`ENOENT open '${spaced}' token=${token}`, { tokens: [token], peerRawKeys: [peer] });
  assert.equal(spacedLog.includes("..."), false);
  assert.equal(spacedLog.includes("/tmp/"), false);
  assert.equal(spacedLog.includes("my dir"), false);
  assert.equal(spacedLog.includes("用户"), false);
  assert.equal(spacedLog.includes(token), false);
  for (let i = 0; i + 4 <= token.length; i++) assert.equal(spacedLog.includes(token.slice(i, i + 4)), false);
  assert.match(spacedLog, /lexis\.config\.json/);

  const naLog = redactDiagText(`failed ${nonAscii}`, { tokens: [token] });
  assert.equal(naLog.includes("synthetic"), false);
  assert.equal(naLog.includes("配置目录"), false);
  assert.match(naLog, /lexis\.config\.json/);

  assert.equal(displayNameFromPath(win), "lexis.config.json");
  const winLog = redactDiagText(`open '${win}'`, { tokens: [token] });
  assert.equal(winLog.includes("Users"), false);
  assert.equal(winLog.includes("alice data"), false);
  assert.match(winLog, /lexis\.config\.json/);

  const ev = sanitizeDiagEvent(
    {
      kind: "alert_fired",
      ruleId: "path_not_ready:dns",
      action: "fire",
      atMonoMs: 5,
      ref: peer,
      payload: { frame: "SECRET_PAYLOAD", token },
      stack: "Error: boom\n    at fake",
      token,
      reasonCode: `leak ${token} ${peer} ${spaced}`,
    },
    { tokens: [token], peerRawKeys: [peer] },
  );
  assert.equal(ev.schema, DIAG_SCHEMA);
  assert.equal(ev.ref, "p1");
  assert.equal("payload" in ev, false);
  assert.equal("stack" in ev, false);
  assert.equal("token" in ev, false);
  const dumped = JSON.stringify(ev);
  assert.equal(dumped.includes(token), false);
  assert.equal(dumped.includes(peer), false);
  assert.equal(dumped.includes("/tmp/"), false);
  assert.equal(dumped.includes("my dir"), false);
  assert.equal(dumped.includes("SECRET_PAYLOAD"), false);
  assert.equal(dumped.includes("at fake"), false);
  for (let i = 0; i + 4 <= token.length; i++) assert.equal(dumped.includes(token.slice(i, i + 4)), false);
});

test("r11: synth source has no net/dgram/dns/http/https/tls/child_process/fetch imports", () => {
  const src = readFileSync(SYNTH, "utf8");
  const survey = staticImportSurvey(src);
  assert.deepEqual(survey.forbiddenHits, []);
  assert.deepEqual(survey.fetchHits, []);
  assert.equal(survey.ok, true);
  assert.equal(/from\s+["']node:(net|dgram|dns|http|https|http2|tls|child_process)["']/.test(src), false);
});

test("r11: default-disabled engine never fires; clearHoldMs must exceed fireHoldMs", () => {
  const off = createAlertEngine({ enabled: false, alertsEnabled: false, fireHoldMs: 1, clearHoldMs: 2 });
  const dnsFail = reportOf({ datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready" } } });
  const r = off.step({ report: dnsFail, nowMonoMs: 100 });
  assert.equal(r.skipped, "disabled");
  assert.equal(r.fired.length, 0);
  const bad = createAlertEngine({ enabled: true, alertsEnabled: true, fireHoldMs: 10, clearHoldMs: 10 });
  assert.equal(bad.enabled, false);
  assert.equal(bad.step({ report: dnsFail, nowMonoMs: 100 }).rejected, "clearHoldMs_must_exceed_fireHoldMs");
});


test("r11: G1 E READY is healthy only with independent source and non-fixture report; negatives do not fire e2e_healthy", () => {
  const hold = [0, 1_000, 2_000, 5_000];

  function run(report) {
    const v = healthVerdict(report);
    const eng = engine();
    let last;
    for (const t of hold) last = eng.step({ report, nowMonoMs: t });
    return { v, last, firing: eng.firing() };
  }

  const fixtureSource = reportOf({ reachability: { status: "READY", reasonCode: "ok", source: "fixture" } });
  const a = run(fixtureSource);
  assert.equal(a.v.healthy, false);
  assert.equal(a.v.status, "UNKNOWN");
  assert.equal(a.v.reasonCode, "reachability_not_independent");
  assert.equal(a.v.endToEndHealthAllowed, false);
  assert.equal(a.last.fired.some((e) => e.ruleId === "e2e_healthy"), false);
  assert.equal(a.firing.includes("e2e_healthy"), false);

  const fixtureClass = reportOf({
    evidenceClass: "FIXTURE_ONLY",
    reachability: { status: "READY", reasonCode: "ok", source: INDEPENDENT_REACHABILITY_SOURCES[0] },
  });
  const b = run(fixtureClass);
  assert.equal(b.v.healthy, false);
  assert.equal(b.v.reasonCode, "reachability_not_independent");
  assert.equal(b.v.endToEndHealthAllowed, false);
  assert.equal(b.last.fired.some((e) => e.ruleId === "e2e_healthy"), false);
  assert.equal(b.firing.includes("e2e_healthy"), false);

  const missingSource = reportOf({ reachability: { status: "READY", reasonCode: "ok" } });
  delete missingSource.reachability.source;
  const c = run(missingSource);
  assert.equal(c.v.healthy, false);
  assert.equal(c.v.reasonCode, "reachability_not_independent");
  assert.equal(c.v.endToEndHealthAllowed, false);
  assert.equal(c.last.fired.some((e) => e.ruleId === "e2e_healthy"), false);
  assert.equal(c.firing.includes("e2e_healthy"), false);

  const independent = reportOf({
    evidenceClass: "IN_PROCESS",
    reachability: { status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" },
  });
  const d = run(independent);
  assert.equal(d.v.healthy, true);
  assert.equal(d.v.endToEndHealthAllowed, true);
  assert.equal(d.v.reasonCode, "all_required_ready");
  assert.equal(d.firing.includes("e2e_healthy"), true);
});

test("r11: G2 path/static/liveness not_ready fire only for in_process leaves on non-FIXTURE_ONLY reports", () => {
  const fixtureDns = reportOf({
    evidenceClass: "FIXTURE_ONLY",
    datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready", source: "fixture" } },
  });
  const eng1 = engine();
  eng1.step({ report: fixtureDns, nowMonoMs: 0 });
  const r1 = eng1.step({ report: fixtureDns, nowMonoMs: 1_000 });
  assert.equal(r1.fired.length, 0);
  assert.equal(eng1.firing().includes("path_not_ready:dns"), false);

  const inProcessReportFixtureLeaf = reportOf({
    evidenceClass: "IN_PROCESS",
    datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready", source: "fixture" } },
  });
  const eng2 = engine();
  eng2.step({ report: inProcessReportFixtureLeaf, nowMonoMs: 0 });
  const r2 = eng2.step({ report: inProcessReportFixtureLeaf, nowMonoMs: 1_000 });
  assert.equal(r2.fired.some((e) => e.ruleId === "path_not_ready:dns"), false);

  const fixtureStatic = reportOf({
    evidenceClass: "FIXTURE_ONLY",
    static: leaf({ status: "NOT_READY", reasonCode: "config_reload_failed", source: "fixture" }),
  });
  const eng3 = engine();
  eng3.step({ report: fixtureStatic, nowMonoMs: 0 });
  const r3 = eng3.step({ report: fixtureStatic, nowMonoMs: 1_000 });
  assert.equal(r3.fired.some((e) => e.ruleId === "static_not_ready"), false);
  assert.equal(eng3.firing().includes("liveness_not_ready"), false);
});

test("r11: G3 static survey fails nine forbidden writings and does not false-hit synth source", () => {
  const src = readFileSync(SYNTH, "utf8");
  const self = staticImportSurvey(src);
  assert.deepEqual(self.forbiddenHits, []);
  assert.deepEqual(self.fetchHits, []);
  assert.equal(self.ok, true);

  const samples = {
    multiline: 'import {\n  createConnection\n} from "node:net";\n',
    dynamic: 'const m = await import("node:net");\n',
    exportFrom: 'export * from "node:dgram";\n',
    http2: 'import http2 from "node:http2";\n',
    globalFetch: 'globalThis.fetch("https://example");\n',
    alias: "const f = fetch;\nf(url);\n",
    bracket: 'globalThis["fet"+"ch"](url);\n',
    createRequire: 'import { createRequire } from "node:module"; const r = createRequire(import.meta.url); r("net");\n',
    websocket: 'const ws = new WebSocket("wss://example");\n',
  };
  assert.equal(Object.keys(samples).length, 9);
  for (const [name, code] of Object.entries(samples)) {
    const survey = staticImportSurvey(code);
    assert.equal(survey.ok, false, name);
  }
});

test("r11: G3 runtime guard is the primary zero-traffic evidence for synth load", () => {
  const preload = resolve(HERE, "lexis-diag-synth-guard-preload.mjs");
  const probe = resolve(HERE, "lexis-diag-synth-guard-probe.mjs");
  const run = spawnSync(process.execPath, ["--import", preload, probe], {
    encoding: "utf8",
    timeout: 10_000,
    cwd: HERE,
    env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" },
  });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const report = JSON.parse(run.stdout.trim().split("\n").at(-1));
  assert.equal(report.ok, true);
  assert.equal(report.schema, DIAG_SCHEMA);
  assert.equal(report.hitsAfterLoad.length, 0);
  assert.equal(Array.isArray(report.hitsBefore) && report.hitsBefore.length === 0, true);
  const after = report.hitsAfterBlocked;
  const resolveHits = after.filter((h) => h.kind === "resolve" && String(h.specifier).includes("net"));
  assert.ok(resolveHits.length >= 1 || (report.blocked && (report.blocked.useName === "GuardBlockedError" || /GUARD_BLOCKED/.test(report.blocked.useMessage || ""))), JSON.stringify(report.blocked));
  assert.notEqual(report.blocked.used, "no-throw");
});

test("r11: G4 lookalike reasons are missing_response and never observed_ok", () => {
  for (const raw of ["broken_pipe", "token_rejected", "lookup_error", "booked"]) {
    assert.equal(classifyProbeOutcome({ kind: raw }), "missing_response", raw);
    assert.equal(classifyProbeOutcome({ reason: raw }), "missing_response", raw);
    assert.notEqual(classifyProbeOutcome({ kind: raw }), "observed_ok", raw);
  }
  assert.equal(classifyProbeOutcome({ kind: "timeout" }), "missing_response");
  assert.equal(classifyProbeOutcome({ kind: "redial_failed" }), "invalid_probe");
  assert.equal(classifyProbeOutcome({ kind: "host_unreachable" }), "invalid_probe");
  assert.equal(classifyProbeOutcome({ kind: "ECONNRESET" }), "observed_failure");
  assert.equal(classifyProbeOutcome({ probeClass: "observed_ok" }), "observed_ok");
  assert.equal(classifyProbeOutcome({ kind: "ok" }), "observed_ok");
  assert.equal(classifyProbeOutcome({ kind: "session_ready" }), "missing_response");
});

test("r11: G5 UNC and unquoted spaced backslash paths redact to a filename or [path]", () => {
  const unc = "\\\\fileserver\\share\\secret dir\\lexis.config.json";
  const uncNa = "\\\\fileserver\\share\\配置 目录\\lexis.config.json";
  const shareOnly = "\\\\fileserver\\share";

  const u = redactDiagText(`open ${unc}`);
  assert.equal(u.includes("fileserver"), false);
  assert.equal(u.includes("share"), false);
  assert.equal(u.includes("secret dir"), false);
  assert.match(u, /lexis\.config\.json/);

  const n = redactDiagText(`failed ${uncNa}`);
  assert.equal(n.includes("fileserver"), false);
  assert.equal(n.includes("配置"), false);
  assert.equal(n.includes("目录"), false);
  assert.match(n, /lexis\.config\.json/);

  const quoted = redactDiagText(`open '${uncNa}'`);
  assert.equal(quoted.includes("fileserver"), false);
  assert.equal(quoted.includes("配置"), false);
  assert.match(quoted, /lexis\.config\.json/);

  assert.equal(displayNameFromPath(shareOnly), "[path]");
  assert.equal(redactDiagText(shareOnly), "[path]");
});

test("r11: P3 caller-supplied limits are capped by DEFAULT_LIMITS", () => {
  const capped = capLimits({ probeWindow: 1e9, maxAlerts: 1e9, eventLogLimit: 1e9 });
  assert.equal(capped.probeWindow, DEFAULT_LIMITS.probeWindow);
  assert.equal(capped.maxAlerts, DEFAULT_LIMITS.maxAlerts);
  assert.equal(capped.eventLogLimit, DEFAULT_LIMITS.eventLogLimit);

  const eng = engine({ limits: { probeWindow: 1e9, maxAlerts: 1e9 } });
  const report = reportOf();
  for (let i = 0; i < 3000; i++) {
    eng.step({
      report,
      nowMonoMs: 10_000 + i,
      probeOutcomes: [{ probeClass: "missing_response" }],
    });
  }
  const last = eng.step({ report, nowMonoMs: 20_000, probeOutcomes: [] });
  const total = Object.values(last.counts).reduce((a, b) => a + b, 0);
  assert.equal(total, DEFAULT_LIMITS.probeWindow);
  assert.ok(total < 3000);
});


test("r11: R2-G1a A-D participating leaves must be exact in_process or health is UNKNOWN", () => {
  const hold = [0, 1_000, 2_000, 5_000];
  function run(report) {
    const v = healthVerdict(report);
    const eng = engine();
    let last;
    for (const t of hold) last = eng.step({ report, nowMonoMs: t });
    return { v, last, firing: eng.firing() };
  }
  const independent = { status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" };

  const allFixture = reportOf({
    reachability: independent,
    liveness: leaf({ source: "fixture" }),
    static: leaf({ source: "fixture" }),
    session: leaf({ source: "fixture", outboundEstablishedCount: 1, outboundPendingCount: 0, inboundEstablishedCount: 1 }),
    datapath: { listeners: { source: "fixture" }, takeover: { source: "fixture" }, dns: { source: "fixture" } },
  });
  const a = run(allFixture);
  assert.equal(a.v.healthy, false);
  assert.equal(a.v.status, "UNKNOWN");
  assert.equal(a.v.reasonCode, "layer_evidence_not_in_process");
  assert.equal(a.v.endToEndHealthAllowed, false);
  assert.equal(a.firing.includes("e2e_healthy"), false);
  assert.equal(a.last.fired.some((e) => e.ruleId === "e2e_healthy"), false);

  const dnsFixture = reportOf({ reachability: independent, datapath: { dns: { source: "fixture" } } });
  const b = run(dnsFixture);
  assert.equal(b.v.healthy, false);
  assert.equal(b.v.reasonCode, "layer_evidence_not_in_process");
  assert.equal(b.v.endToEndHealthAllowed, false);
  assert.equal(b.firing.includes("e2e_healthy"), false);

  const missingSource = reportOf({ reachability: independent });
  delete missingSource.datapath.dns.source;
  const c = run(missingSource);
  assert.equal(c.v.healthy, false);
  assert.equal(c.v.reasonCode, "layer_evidence_not_in_process");
  assert.equal(c.v.endToEndHealthAllowed, false);
  assert.equal(c.firing.includes("e2e_healthy"), false);
});

test("r11: R2-G1b/G2a non-production evidenceClass variants are not healthy and do not fire path alerts", () => {
  const independent = { status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" };
  const variants = ["fixture_only", " FIXTURE_ONLY ", 123, undefined];
  for (const ev of variants) {
    const report = reportOf({
      evidenceClass: ev,
      reachability: independent,
      datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready" } },
    });
    if (ev === undefined) delete report.evidenceClass;
    assert.equal(isNonProductionReport(report), true, String(ev));
    assert.equal(isNonProductionEvidenceClass(report.evidenceClass), true, String(ev));
    const v = healthVerdict(report);
    assert.equal(v.healthy, false, String(ev));
    assert.equal(v.status, "UNKNOWN", String(ev));
    assert.equal(v.reasonCode, "reachability_not_independent", String(ev));
    assert.equal(v.endToEndHealthAllowed, false, String(ev));
    const eng = engine();
    eng.step({ report, nowMonoMs: 0 });
    const last = eng.step({ report, nowMonoMs: 1_000 });
    assert.equal(last.fired.length, 0, String(ev));
    assert.equal(eng.firing().includes("path_not_ready:dns"), false, String(ev));
    assert.equal(eng.firing().includes("e2e_healthy"), false, String(ev));
  }
});

test("r11: R2-G1c independent source requires a string exactly equal to a whitelist value", () => {
  const obj = { toString() { return "independent"; } };
  const variants = ["Independent", " independent ", "INDEPENDENT\n", ["independent"], obj];
  for (const source of variants) {
    assert.equal(isIndependentReachabilitySource(source), false, String(source));
    const report = reportOf({ reachability: { status: "READY", reasonCode: "ok", source } });
    const v = healthVerdict(report);
    assert.equal(v.healthy, false, String(source));
    assert.equal(v.reasonCode, "reachability_not_independent", String(source));
    assert.equal(v.endToEndHealthAllowed, false, String(source));
    const eng = engine();
    let last;
    for (const t of [0, 1_000, 2_000, 5_000]) last = eng.step({ report, nowMonoMs: t });
    assert.equal(last.fired.some((e) => e.ruleId === "e2e_healthy"), false, String(source));
    assert.equal(eng.firing().includes("e2e_healthy"), false, String(source));
  }
  assert.equal(isIndependentReachabilitySource("independent"), true);
  assert.equal(isIndependentReachabilitySource("authorized_probe"), true);
  assert.equal(isIndependentReachabilitySource("authorized_reachability"), true);
});

test("r11: R2-G2b fixture-only READY must not clear an in_process path alert", () => {
  const dnsFail = reportOf({ datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready" } } });
  const fixtureReady = reportOf({ evidenceClass: "FIXTURE_ONLY" });
  const spacedReady = reportOf({ evidenceClass: " FIXTURE_ONLY " });
  const dnsOk = reportOf();
  const eng = engine();
  eng.step({ report: dnsFail, nowMonoMs: 0 });
  eng.step({ report: dnsFail, nowMonoMs: 1_000 });
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);

  eng.step({ report: fixtureReady, nowMonoMs: 2_000 });
  const still = eng.step({ report: fixtureReady, nowMonoMs: 5_000 });
  assert.equal(still.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);

  const still2 = eng.step({ report: spacedReady, nowMonoMs: 8_000 });
  assert.equal(still2.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);

  eng.step({ report: dnsOk, nowMonoMs: 9_000 });
  const mid = eng.step({ report: dnsOk, nowMonoMs: 11_999 });
  assert.equal(mid.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);
  const cleared = eng.step({ report: dnsOk, nowMonoMs: 12_000 });
  assert.equal(cleared.cleared.length, 1);
  assert.equal(cleared.cleared[0].ruleId, "path_not_ready:dns");
  assert.equal(eng.firing().includes("path_not_ready:dns"), false);
});

test("r11: P3 quoted trailing-slash directories become [path]; reasonCode prefers in_process leaves", () => {
  const quoted = redactDiagText('open "/home/my dir/用户/"');
  assert.equal(quoted.includes("用户"), false);
  assert.equal(quoted.includes("my dir"), false);
  assert.match(quoted, /\[path\]/);
  assert.equal(displayNameFromPath("/home/my dir/用户/"), "[path]");
  assert.equal(displayNameFromPath("C:\\\\Users\\\\alice data\\\\"), "[path]");

  const mixed = reportOf({
    datapath: {
      listeners: { status: "NOT_READY", reasonCode: "fixture_listeners_down", source: "fixture" },
      takeover: { status: "NOT_READY", reasonCode: "takeover_failed", source: "in_process" },
    },
  });
  const paths = classifyPaths(mixed);
  // r5 / R4-S: any untrusted leaf makes the path UNKNOWN (default-deny).
  // Mixed fixture+in_process NOT_READY is no longer aggregated as path NOT_READY.
  // Alert fire still prefers the in_process NOT_READY reason (conservative trigger).
  assert.equal(paths.service_behind_nat.status, "UNKNOWN");
  assert.equal(paths.service_behind_nat.reasonCode, "layer_evidence_not_in_process");
  assert.equal(paths.service_behind_nat.trusted, false);
  const eng = engine();
  eng.step({ report: mixed, nowMonoMs: 0 });
  const fired = eng.step({ report: mixed, nowMonoMs: 1_000 });
  const ev = fired.fired.find((e) => e.ruleId === "path_not_ready:service_behind_nat");
  assert.equal(ev.reasonCode, "takeover_failed");
  assert.equal(String(ev.reasonCode).includes("fixture_listeners"), false);
});


test("r11: R3-G1 invalid or fixture applicability cannot exclude a path or yield health", () => {
  const hold = [0, 1_000, 2_000, 5_000];
  const independent = { status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" };
  function run(report) {
    const v = healthVerdict(report);
    const eng = engine();
    let last;
    for (const t of hold) last = eng.step({ report, nowMonoMs: t });
    return { v, last, firing: eng.firing() };
  }
  function refuteHealth(got, reason, label) {
    assert.equal(got.v.healthy, false, label);
    assert.equal(got.v.status, "UNKNOWN", label);
    assert.equal(got.v.reasonCode, reason, label);
    assert.equal(got.v.endToEndHealthAllowed, false, label);
    assert.equal(got.firing.includes("e2e_healthy"), false, label);
    assert.equal(got.last.fired.some((e) => e.ruleId === "e2e_healthy"), false, label);
  }

  const requiredUpper = reportOf({
    reachability: independent,
    datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready", applicability: "REQUIRED", source: "in_process" } },
  });
  refuteHealth(run(requiredUpper), "applicability_invalid", "REQUIRED");

  const fixtureNa = reportOf({
    reachability: independent,
    datapath: { dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode", source: "fixture" } },
  });
  // r6: linux/system-forward dns is computed required; hand-written not_applicable is invalid.
  refuteHealth(run(fixtureNa), "applicability_invalid", "fixture not_applicable on required dns");

  const fixtureComputedNa = reportOf({
    reachability: independent,
    datapath: { windowsWintun: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" } },
  });
  refuteHealth(run(fixtureComputedNa), "layer_evidence_not_in_process", "fixture computed not_applicable");

  const missingApp = reportOf({
    reachability: independent,
    datapath: { dns: { source: "fixture", status: "READY", reasonCode: "ok" } },
  });
  delete missingApp.datapath.dns.applicability;
  refuteHealth(run(missingApp), "applicability_invalid", "missing applicability");

  const allFixtureNa = reportOf({
    reachability: independent,
    session: leaf({ applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" }),
    datapath: {
      listeners: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" },
      takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" },
      dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" },
      windowsWintun: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" },
      androidVpn: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" },
    },
  });
  // r6: session/listeners (and linux/sf takeover,dns) are computed required; marking them N/A is invalid.
  refuteHealth(run(allFixtureNa), "applicability_invalid", "all fixture not_applicable");

  const allInProcessNa = reportOf({
    reachability: independent,
    session: leaf({ applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "in_process" }),
    datapath: {
      listeners: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "in_process" },
      takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "in_process" },
      dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "in_process" },
    },
  });
  // r6: PR010 table always requires session and listeners, so hand-written all-N/A is
  // applicability_invalid rather than no_required_path (that reason is now unreachable
  // for a legal role/mode/platform).
  refuteHealth(run(allInProcessNa), "applicability_invalid", "no required path / all in_process not_applicable");
});

test("r11: R3-G2 path clear requires every required leaf to be in_process READY", () => {
  const dnsLikeFail = reportOf({
    datapath: { takeover: { status: "NOT_READY", reasonCode: "takeover_failed", source: "in_process" } },
  });
  const fixtureTakeoverReady = reportOf({
    datapath: { takeover: { status: "READY", reasonCode: "ok", source: "fixture" } },
  });
  const inProcessReady = reportOf();
  const eng = engine();
  eng.step({ report: dnsLikeFail, nowMonoMs: 0 });
  eng.step({ report: dnsLikeFail, nowMonoMs: 1_000 });
  assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true);

  eng.step({ report: fixtureTakeoverReady, nowMonoMs: 2_000 });
  const still = eng.step({ report: fixtureTakeoverReady, nowMonoMs: 5_000 });
  assert.equal(still.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true);
  assert.equal(eng.firing().includes("e2e_healthy"), false);

  eng.step({ report: inProcessReady, nowMonoMs: 6_000 });
  const mid = eng.step({ report: inProcessReady, nowMonoMs: 8_999 });
  assert.equal(mid.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true);
  const cleared = eng.step({ report: inProcessReady, nowMonoMs: 9_000 });
  assert.equal(cleared.cleared.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true);
  assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), false);
});

test("r11: R3-G3 unhealthy verdicts reset the e2e_healthy hold; continuous health still fires at fireHold", () => {
  const independent = { status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" };
  const healthy = reportOf({ reachability: independent });
  const interrupts = {
    FIXTURE_ONLY: reportOf({ evidenceClass: "FIXTURE_ONLY", reachability: independent }),
    fixture_leaf: reportOf({ reachability: independent, datapath: { dns: { source: "fixture" } } }),
    in_process_NOT_READY: reportOf({
      reachability: independent,
      datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready", source: "in_process" } },
    }),
  };
  for (const [name, bad] of Object.entries(interrupts)) {
    const eng = engine();
    eng.step({ report: healthy, nowMonoMs: 0 });
    eng.step({ report: bad, nowMonoMs: 500 });
    const at1000 = eng.step({ report: healthy, nowMonoMs: 1_000 });
    assert.equal(at1000.fired.some((e) => e.ruleId === "e2e_healthy"), false, name + "@1000");
    assert.equal(eng.firing().includes("e2e_healthy"), false, name + " firing@1000");
    const at2000 = eng.step({ report: healthy, nowMonoMs: 2_000 });
    assert.equal(at2000.fired.some((e) => e.ruleId === "e2e_healthy"), true, name + "@2000");
    assert.equal(eng.firing().includes("e2e_healthy"), true, name + " firing@2000");
  }
  const control = engine();
  control.step({ report: healthy, nowMonoMs: 0 });
  control.step({ report: healthy, nowMonoMs: 500 });
  const c1000 = control.step({ report: healthy, nowMonoMs: 1_000 });
  assert.equal(c1000.fired.some((e) => e.ruleId === "e2e_healthy"), true, "control@1000");
});


test("r11: R4-G1 B-group wrong applicability cannot clear an in_process takeover alert", () => {
  const badT = reportOf({ datapath: { takeover: { status: "NOT_READY", reasonCode: "takeover_lost", source: "in_process" } } });
  const variants = ["REQUIRED", " required", undefined, ["required"], "optional"];
  for (const app of variants) {
    const label = app === undefined ? "undefined" : JSON.stringify(app);
    const g = reportOf({ datapath: { takeover: { applicability: app, status: "NOT_READY", reasonCode: "takeover_lost", source: "in_process" } } });
    if (app === undefined) delete g.datapath.takeover.applicability;
    const ev = evaluateEvidence(g);
    assert.equal(ev.leaves.takeover.valid, false, label + " valid");
    assert.equal(ev.leaves.takeover.trusted, true, label + " trusted");
    assert.equal(ev.paths.service_behind_nat.trusted, false, label + " path trusted");
    assert.equal(ev.paths.service_behind_nat.status, "UNKNOWN", label + " path status");
    const eng = engine();
    eng.step({ report: badT, nowMonoMs: 0 });
    eng.step({ report: badT, nowMonoMs: 1_000 });
    assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true, label + " fired");
    eng.step({ report: g, nowMonoMs: 2_000 });
    const still = eng.step({ report: g, nowMonoMs: 5_000 });
    assert.equal(still.cleared.length, 0, label + " cleared@5000");
    assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true, label + " still firing");
    const ready = reportOf();
    eng.step({ report: ready, nowMonoMs: 6_000 });
    const mid = eng.step({ report: ready, nowMonoMs: 8_999 });
    assert.equal(mid.cleared.length, 0, label + " mid");
    const cleared = eng.step({ report: ready, nowMonoMs: 9_000 });
    assert.equal(cleared.cleared.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true, label + " hysteresis clear");
    assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), false, label + " after clear");
  }
});

test("r11: R4-G1 C1-C3 fixture not_applicable leaves cannot clear a service path alert", () => {
  const badT = reportOf({ datapath: { takeover: { status: "NOT_READY", reasonCode: "takeover_lost", source: "in_process" } } });
  const cases = {
    C1: reportOf({ datapath: { takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" } } }),
    C2: reportOf({ datapath: { takeover: { applicability: "not_applicable", status: "NOT_READY", reasonCode: "na", source: "fixture" } } }),
    C3: reportOf({ datapath: { windowsWintun: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" } } }),
  };
  for (const [name, mixed] of Object.entries(cases)) {
    const ev = evaluateEvidence(mixed);
    assert.equal(ev.paths.service_behind_nat.trusted, false, name + " path trusted");
    assert.equal(ev.paths.service_behind_nat.status, "UNKNOWN", name + " path status");
    const eng = engine();
    eng.step({ report: badT, nowMonoMs: 0 });
    eng.step({ report: badT, nowMonoMs: 1_000 });
    assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true, name + " fired");
    eng.step({ report: mixed, nowMonoMs: 2_000 });
    const still = eng.step({ report: mixed, nowMonoMs: 5_000 });
    assert.equal(still.cleared.length, 0, name + " cleared@5000");
    assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true, name + " still firing");
  }
  const fireMix = reportOf({
    datapath: {
      takeover: { status: "NOT_READY", reasonCode: "takeover_lost", source: "in_process" },
      windowsWintun: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "na", source: "fixture" },
    },
  });
  const eng = engine();
  eng.step({ report: fireMix, nowMonoMs: 0 });
  const fired = eng.step({ report: fireMix, nowMonoMs: 1_000 });
  assert.equal(fired.fired.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true, "C4 mixed still fires");
});

test("r11: R4-G2 D-group liveness/static schema-required applicability cannot yield health or clear", () => {
  const independent = { status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" };
  const cases = [
    ["liveness not_applicable NOT_READY", { liveness: leaf({ applicability: "not_applicable", status: "NOT_READY" }) }, "liveness_not_ready"],
    ["static not_applicable NOT_READY", { static: leaf({ applicability: "not_applicable", status: "NOT_READY" }) }, "static_not_ready"],
    ["static not_applicable READY", { static: leaf({ applicability: "not_applicable", status: "READY" }) }, null],
    ["static REQUIRED NOT_READY", { static: leaf({ applicability: "REQUIRED", status: "NOT_READY" }) }, "static_not_ready"],
  ];
  for (const [name, over, expectFire] of cases) {
    const r = reportOf({ reachability: independent, ...over });
    const v = healthVerdict(r);
    assert.equal(v.healthy, false, name + " healthy");
    assert.equal(v.status, "UNKNOWN", name + " status");
    assert.equal(v.reasonCode, "applicability_invalid", name + " reason");
    assert.equal(v.endToEndHealthAllowed, false, name + " e2e allowed");
    const ev = evaluateEvidence(r);
    if (name.startsWith("liveness")) assert.equal(ev.leaves.liveness.valid, false, name + " valid");
    else assert.equal(ev.leaves.static.valid, false, name + " valid");
    const eng = engine();
    eng.step({ report: r, nowMonoMs: 0 });
    const s = eng.step({ report: r, nowMonoMs: 1_000 });
    assert.equal(s.fired.some((e) => e.ruleId === "e2e_healthy"), false, name + " e2e_healthy");
    assert.equal(eng.firing().includes("e2e_healthy"), false, name + " e2e firing");
    if (expectFire) {
      assert.equal(s.fired.some((e) => e.ruleId === expectFire), true, name + " conservative fire");
    }
  }

  const bs = reportOf({ static: leaf({ status: "NOT_READY", reasonCode: "config_reload_failed" }) });
  for (const [name, g] of [
    ["D2 REQUIRED still NOT_READY", reportOf({ static: leaf({ applicability: "REQUIRED", status: "NOT_READY", reasonCode: "config_reload_failed" }) })],
    ["D3 not_applicable still NOT_READY", reportOf({ static: leaf({ applicability: "not_applicable", status: "NOT_READY", reasonCode: "config_reload_failed" }) })],
    ["D2b REQUIRED READY", reportOf({ static: leaf({ applicability: "REQUIRED", status: "READY", reasonCode: "config_loaded" }) })],
  ]) {
    const eng = engine();
    eng.step({ report: bs, nowMonoMs: 0 });
    eng.step({ report: bs, nowMonoMs: 1_000 });
    assert.equal(eng.firing().includes("static_not_ready"), true, name + " fired");
    eng.step({ report: g, nowMonoMs: 2_000 });
    const still = eng.step({ report: g, nowMonoMs: 5_000 });
    assert.equal(still.cleared.length, 0, name + " cleared@5000");
    assert.equal(eng.firing().includes("static_not_ready"), true, name + " still firing");
  }
});

test("r11: R4-G3 not_applicable plus READY or NOT_READY is invalid and cannot clear", () => {
  const dnsFail = reportOf({ datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready", source: "in_process" } } });
  for (const [name, status] of [["NOT_READY", "NOT_READY"], ["READY", "READY"]]) {
    // After fire, switch to fixed-port where dns is computed N/A, but status is not UNKNOWN.
    const bad = reportOf({
      mode: "fixed-port",
      datapath: { dns: { applicability: "not_applicable", status, reasonCode: "dns_not_in_mode", source: "in_process" } },
    });
    const ev = evaluateEvidence(bad);
    assert.equal(ev.leaves.dns.valid, false, name + " valid");
    assert.equal(ev.paths.dns.trusted, false, name + " path trusted");
    assert.equal(ev.paths.dns.status, "UNKNOWN", name + " path status");
    const eng = engine();
    eng.step({ report: dnsFail, nowMonoMs: 0 });
    eng.step({ report: dnsFail, nowMonoMs: 1_000 });
    assert.equal(eng.firing().includes("path_not_ready:dns"), true, name + " fired");
    eng.step({ report: bad, nowMonoMs: 2_000 });
    const still = eng.step({ report: bad, nowMonoMs: 5_000 });
    assert.equal(still.cleared.length, 0, name + " cleared@5000");
    assert.equal(eng.firing().includes("path_not_ready:dns"), true, name + " still firing");
  }
  // Legal N/A: fixed-port (or any non-linux-sf) dns is computed not_applicable.
  const legalNa = reportOf({
    mode: "fixed-port",
    datapath: { dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode", source: "not_run" } },
  });
  const evNa = evaluateEvidence(legalNa);
  assert.equal(evNa.leaves.dns.valid, true);
  assert.equal(evNa.leaves.dns.trusted, true);
  assert.equal(evNa.paths.dns.trusted, true);
  assert.equal(evNa.paths.dns.applicability, "not_applicable");
  const eng = engine();
  eng.step({ report: dnsFail, nowMonoMs: 0 });
  eng.step({ report: dnsFail, nowMonoMs: 1_000 });
  eng.step({ report: legalNa, nowMonoMs: 2_000 });
  const mid = eng.step({ report: legalNa, nowMonoMs: 4_999 });
  assert.equal(mid.cleared.length, 0);
  const cleared = eng.step({ report: legalNa, nowMonoMs: 5_000 });
  assert.equal(cleared.cleared.some((e) => e.ruleId === "path_not_ready:dns"), true);
});

test("r11: R4-S property I1-I4 on random reports with a fixed seed", () => {
  const PROPERTY_SEED = 202611221427;
  const STANDALONE = 10_000;
  const SEQUENCES = 2_000;
  const APPS = ["required", "required", "required", "not_applicable", "REQUIRED", " required", "optional", undefined, ["required"]];
  const SRCS = ["in_process", "in_process", "in_process", "fixture", "not_run", "not_run", "IN_PROCESS", undefined];
  const STATUSES = ["READY", "READY", "NOT_READY", "UNKNOWN"];
  const ECS = ["IN_PROCESS", "IN_PROCESS", "IN_PROCESS", "FIXTURE_ONLY", "in_process", " FIXTURE_ONLY ", 123, undefined];
  const ESOURCES = ["independent", "independent", "authorized_probe", "authorized_reachability", "fixture", "not_run", "Independent"];
  const MODES = ["system-forward", "system-forward", "fixed-port", "fixed-port", "FIXED-PORT", undefined];
  const PLATS = ["linux", "linux", "windows", "android", "unknown", "LINUX", undefined];
  const ROLES = ["edge", "edge", "gate", "GATE", undefined];

  function mulberry32(a) {
    return function next() {
      a |= 0;
      a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  const rnd = mulberry32(PROPERTY_SEED);
  const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
  const generated = { failClosed: 0, ownerGenerationNull: 0, ownerGenerationMissing: 0, livenessForcedNotRun: 0 };
  const failClosedSeen = new WeakSet();

  function randLeaf(base = {}) {
    const over = {
      applicability: pick(APPS),
      source: pick(SRCS),
      status: pick(STATUSES),
      reasonCode: "synth_rand",
      ...base,
    };
    const l = leaf(over);
    if (over.applicability === undefined) delete l.applicability;
    if (over.source === undefined) delete l.source;
    return l;
  }

  function legalOrRandLeaf(kind, ctx, base = {}) {
    // Intentionally mix legal computed-N/A + not_run/in_process with typo variants.
    if (ctx && rnd() < 0.35) {
      const expected = expectedApplicability(kind, ctx);
      if (expected === "not_applicable") {
        return leaf({
          applicability: "not_applicable",
          status: "UNKNOWN",
          source: pick(["not_run", "not_run", "in_process", "fixture"]),
          reasonCode: "synth_na",
          ...base,
        });
      }
      return leaf({
        applicability: "required",
        status: pick(STATUSES),
        source: pick(["in_process", "in_process", "fixture", "not_run"]),
        reasonCode: "synth_req",
        ...base,
      });
    }
    return randLeaf(base);
  }

  function randReport(over = {}) {
    const ec = Object.prototype.hasOwnProperty.call(over, "evidenceClass") ? over.evidenceClass : pick(ECS);
    const role = Object.prototype.hasOwnProperty.call(over, "role") ? over.role : pick(ROLES);
    const mode = Object.prototype.hasOwnProperty.call(over, "mode") ? over.mode : pick(MODES);
    const platform = Object.prototype.hasOwnProperty.call(over, "platform") ? over.platform : pick(PLATS);
    const ctx = isLegalReportContext({ role, mode, platform }) ? { role, mode, platform } : null;
    const r = reportOf({
      evidenceClass: ec,
      role,
      mode,
      platform,
      liveness: legalOrRandLeaf("liveness", ctx),
      static: legalOrRandLeaf("static", ctx),
      session: legalOrRandLeaf("session", ctx, { outboundEstablishedCount: 1, outboundPendingCount: 0, inboundEstablishedCount: 1 }),
      datapath: {
        listeners: legalOrRandLeaf("listeners", ctx, { count: 1 }),
        takeover: legalOrRandLeaf("takeover", ctx),
        dns: legalOrRandLeaf("dns", ctx),
        windowsWintun: legalOrRandLeaf("windowsWintun", ctx),
        androidVpn: legalOrRandLeaf("androidVpn", ctx),
      },
      reachability: leaf({
        applicability: "required",
        status: pick(["READY", "READY", "READY", "UNKNOWN", "NOT_READY"]),
        reasonCode: "ok",
        source: pick(ESOURCES),
      }),
      ...omit(over, ["datapath", "reachability", "aggregate", "liveness", "static", "session", "evidenceClass", "role", "mode", "platform"]),
    });
    if (ec === undefined) delete r.evidenceClass;
    else r.evidenceClass = ec;
    if (role === undefined) delete r.role;
    else r.role = role;
    if (mode === undefined) delete r.mode;
    else r.mode = mode;
    if (platform === undefined) delete r.platform;
    else r.platform = platform;
    const twist = rnd();
    if (twist < 0.06) {
      const fc = failClosedReport({ reasonCode: twist < 0.03 ? "internal_error" : "unspecified" });
      generated.failClosed += 1;
      failClosedSeen.add(fc);
      return fc;
    }
    if (twist < 0.10) {
      r.ownerGeneration = null;
      generated.ownerGenerationNull += 1;
    } else if (twist < 0.14) {
      delete r.ownerGeneration;
      generated.ownerGenerationMissing += 1;
    } else if (twist < 0.18 && r.liveness) {
      r.liveness = { ...r.liveness, source: "not_run" };
      generated.livenessForcedNotRun += 1;
    }
    return r;
  }

  const EVIDENCE_RULE_PREFIXES = ["path_not_ready:", "static_not_ready", "liveness_not_ready", "e2e_healthy"];
  function isEvidenceRule(id) {
    return EVIDENCE_RULE_PREFIXES.some((p) => (p.endsWith(":") ? id.startsWith(p) : id === p));
  }
  function ruleLeaves(ev, ruleId) {
    if (ruleId === "static_not_ready") return [ev.leaves.static];
    if (ruleId === "liveness_not_ready") return [ev.leaves.liveness];
    if (ruleId.startsWith("path_not_ready:")) {
      const id = ruleId.slice("path_not_ready:".length);
      return (ev.paths[id] && ev.paths[id].leaves) || [];
    }
    return [];
  }

  const t0 = Date.now();
  let sampleCount = 0;
  const violations = { I1: 0, I2: 0, I3: 0, I4: 0 };
  const examples = { I1: null, I2: null, I3: null, I4: null };
  const coverage = { failClosed: 0, unanchored: 0, anchored: 0, ownerGenerationNullish: 0, livenessNotInProcess: 0 };

  function note(inv, msg) {
    violations[inv] += 1;
    if (!examples[inv]) examples[inv] = msg;
  }

  function checkStep(report, step, { allowProbe = false } = {}) {
    sampleCount += 1;
    const ev = evaluateEvidence(report);
    if (ev.report.anchored) coverage.anchored += 1;
    else coverage.unanchored += 1;
    if (!Number.isInteger(report && report.ownerGeneration)) coverage.ownerGenerationNullish += 1;
    if (((report && report.liveness) || {}).source !== "in_process") coverage.livenessNotInProcess += 1;
    if (failClosedSeen.has(report)) coverage.failClosed += 1;
    const v = healthVerdict(report);
    for (const evnt of step.fired) {
      if (evnt.ruleId === "e2e_healthy" && v.healthy !== true) note("I1", "e2e_healthy fired while unhealthy");
    }
    if (v.healthy === true) {
      const firedNr = step.fired.filter((e) => /_not_ready/.test(e.ruleId));
      if (firedNr.length) note("I2", "healthy report fired " + firedNr.map((e) => e.ruleId).join(","));
    }
    for (const evnt of step.cleared) {
      if (!/_not_ready/.test(evnt.ruleId)) continue;
      const leaves = ruleLeaves(ev, evnt.ruleId);
      const bad = leaves.some((l) => !l.valid || !l.trusted || (l.source === "in_process" && l.status === "NOT_READY"));
      if (bad) note("I3", evnt.ruleId + " cleared with invalid/untrusted/in_process NOT_READY leaf");
    }
    if (!ev.report.production) {
      const evFired = step.fired.filter((e) => isEvidenceRule(e.ruleId));
      const evCleared = step.cleared.filter((e) => isEvidenceRule(e.ruleId));
      if (evFired.length || evCleared.length) note("I4", "non-production fired/cleared " + [...evFired, ...evCleared].map((e) => e.ruleId).join(","));
    }
  }

  for (let i = 0; i < STANDALONE; i++) {
    const report = randReport();
    const eng = engine();
    const s0 = eng.step({ report, nowMonoMs: 0 });
    checkStep(report, s0);
    const s1 = eng.step({ report, nowMonoMs: 1_000 });
    checkStep(report, s1);
    if (healthVerdict(report).healthy === true) {
      const fresh = engine();
      fresh.step({ report, nowMonoMs: 0 });
      const steady = fresh.step({ report, nowMonoMs: 1_000 });
      const nr = [...steady.fired, ...fresh.firing().map((id) => ({ ruleId: id }))].filter((e) => /_not_ready/.test(e.ruleId));
      if (nr.length) note("I2", "healthy report steady-state not_ready " + nr.map((e) => e.ruleId).join(","));
    }
  }

  const primedFail = reportOf({
    liveness: leaf({ status: "NOT_READY", reasonCode: "live_down" }),
    static: leaf({ status: "NOT_READY", reasonCode: "static_down" }),
    session: leaf({ status: "NOT_READY", reasonCode: "session_down", outboundEstablishedCount: 0, inboundEstablishedCount: 0 }),
    datapath: {
      listeners: leaf({ status: "NOT_READY", count: 0, reasonCode: "listeners_down" }),
      takeover: leaf({ status: "NOT_READY", reasonCode: "takeover_lost" }),
      dns: leaf({ status: "NOT_READY", reasonCode: "dns_not_ready" }),
    },
  });

  for (let i = 0; i < SEQUENCES; i++) {
    const eng = engine();
    eng.step({ report: primedFail, nowMonoMs: 0 });
    const fired = eng.step({ report: primedFail, nowMonoMs: 1_000 });
    checkStep(primedFail, fired);
    const mid = randReport();
    const sMid = eng.step({ report: mid, nowMonoMs: 2_000 });
    checkStep(mid, sMid);
    const later = randReport();
    const sLater = eng.step({ report: later, nowMonoMs: 5_000 });
    checkStep(later, sLater);
    const recovery = reportOf({
      reachability: leaf({ status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" }),
    });
    const sRec0 = eng.step({ report: recovery, nowMonoMs: 6_000 });
    checkStep(recovery, sRec0);
    const sRec1 = eng.step({ report: recovery, nowMonoMs: 9_000 });
    checkStep(recovery, sRec1);
  }

  const elapsedMs = Date.now() - t0;
  assert.ok(sampleCount >= 10_000, "sampleCount " + sampleCount);
  for (const inv of ["I1", "I2", "I3", "I4"]) {
    assert.equal(violations[inv], 0, inv + " violations=" + violations[inv] + " example=" + examples[inv]);
  }
  // Visible in official T0 output for the report.
  console.log(JSON.stringify({
    property: "R4-S I1-I4",
    seed: PROPERTY_SEED,
    standalone: STANDALONE,
    sequences: SEQUENCES,
    sampleCount,
    elapsedMs,
    violations,
    coverage,
    generated,
  }));
});


test("r11: R5-G1 expectedApplicability matches PR010 computedApplicability for every legal combo", () => {
  let n = 0;
  for (const role of DIAG_ROLES) {
    for (const mode of DIAG_MODES) {
      for (const platform of DIAG_PLATFORMS) {
        const ctx = { role, mode, platform };
        assert.equal(isLegalReportContext(ctx), true, JSON.stringify(ctx));
        for (const kind of DIAG_LEAF_KINDS) {
          const got = expectedApplicability(kind, ctx);
          const pin = computedApplicability(kind, ctx);
          assert.equal(got, pin, `${role}/${mode}/${platform}/${kind}`);
          n += 1;
        }
      }
    }
  }
  assert.equal(n, DIAG_ROLES.length * DIAG_MODES.length * DIAG_PLATFORMS.length * DIAG_LEAF_KINDS.length);
  assert.equal(n, 144);
  // Illegal context is rejected by evaluateEvidence and is not silently defaulted.
  assert.equal(isLegalReportContext({ role: "edge", mode: "FIXED-PORT", platform: "linux" }), false);
  assert.equal(isLegalReportContext({ role: "edge", mode: "fixed-port" }), false);
  console.log(JSON.stringify({ applicabilityCombos: n, roles: DIAG_ROLES.length, modes: DIAG_MODES.length, platforms: DIAG_PLATFORMS.length, kinds: DIAG_LEAF_KINDS.length }));
});

test("r11: R5-G1 PR010 snapshots and memory producer paths are not untrusted merely due to computed N/A leaves", () => {
  const combos = [];
  for (const role of DIAG_ROLES) {
    for (const mode of DIAG_MODES) {
      for (const platform of DIAG_PLATFORMS) combos.push({ role, mode, platform });
    }
  }

  function factsOf(ctx, extra = {}) {
    return {
      ownerGeneration: 1,
      heartbeatSec: 30,
      heartbeatValidated: true,
      requiredPeersDefined: true,
      requiredPeersAllEstablished: true,
      outboundEstablishedCount: 1,
      inboundEstablishedCount: 1,
      dnsListening: true,
      dnsHijacked: true,
      producer: { static: { status: "READY", reasonCode: "config_loaded", observedAtMonoMs: 1000, expiresAtMonoMs: 61000, ownerGeneration: 1 } },
      ...ctx,
      ...extra,
    };
  }

  function assertNaNotTheSoleReason(rep, label) {
    const ev = evaluateEvidence(rep);
    assert.equal(ev.report.contextOk, true, label + " context");
    for (const [id, leaf] of Object.entries(ev.leaves)) {
      if (id === "reachability") continue;
      if (leaf.expectedApplicability === "not_applicable" && leaf.applicability === "not_applicable" && leaf.status === "UNKNOWN" && (leaf.source === "in_process" || leaf.source === "not_run")) {
        assert.equal(leaf.valid, true, `${label} ${id} valid`);
        assert.equal(leaf.trusted, true, `${label} ${id} trusted`);
      }
    }
    for (const [id, path] of Object.entries(ev.paths)) {
      const solelyNa = path.leaves.every((l) =>
        l.valid && (l.trusted || (l.expectedApplicability === "not_applicable" && (l.source === "in_process" || l.source === "not_run"))),
      );
      if (solelyNa) {
        assert.equal(path.trusted, true, `${label} path ${id} must not be untrusted solely due to computed N/A`);
      }
    }
  }

  for (const ctx of combos) {
    const snap = buildInProcessSnapshot(factsOf(ctx), 1000);
    const rep = evaluateReadiness({ ...snap, nowMonoMs: 1000 });
    assertNaNotTheSoleReason(rep, `snapshot ${ctx.role}/${ctx.mode}/${ctx.platform}`);
  }

  for (const ctx of combos) {
    const mp = createMemoryProducer({ ownerGeneration: 1, heartbeatSec: 30, heartbeatValidated: true, nowMonoMs: 1000, ...ctx });
    mp.observe("liveness", { status: "READY", reasonCode: "process_handler_ok" });
    mp.observe("static", { status: "READY", reasonCode: "config_loaded" });
    mp.observe("session", { status: "READY", reasonCode: "session_established", outboundEstablishedCount: 1, inboundEstablishedCount: 1 });
    mp.observe("listeners", { status: "READY", reasonCode: "listeners_bound", count: 1 });
    for (const kind of ["takeover", "dns", "windowsWintun", "androidVpn"]) {
      if (expectedApplicability(kind, ctx) === "required") {
        mp.observe(kind, { status: "READY", reasonCode: "ok" });
      }
    }
    const rep = evaluateReadiness({ ...mp.snapshot(), nowMonoMs: 1000 });
    assertNaNotTheSoleReason(rep, `producer ${ctx.role}/${ctx.mode}/${ctx.platform}`);
    const ev = evaluateEvidence(rep);
    assert.equal(ev.paths.service_behind_nat.trusted, true, `producer ${ctx.role}/${ctx.mode}/${ctx.platform} service trusted`);
  }

  console.log(JSON.stringify({ compatibilityContexts: combos.length, producers: 2, total: combos.length * 2 }));
});

test("r11: R5-G1 memory-producer listeners NOT_READY then READY clears after clearHold", () => {
  const ctx = { role: "edge", mode: "fixed-port", platform: "linux" };
  const mp = createMemoryProducer({ ownerGeneration: 1, heartbeatSec: 30, heartbeatValidated: true, nowMonoMs: 0, ...ctx });
  function reportAt(t, listenerStatus) {
    mp.setNow(t);
    mp.observe("liveness", { status: "READY", reasonCode: "process_handler_ok" });
    mp.observe("static", { status: "READY", reasonCode: "config_loaded" });
    mp.observe("session", { status: "READY", reasonCode: "session_established", outboundEstablishedCount: 1, inboundEstablishedCount: 1 });
    mp.observe("listeners", {
      status: listenerStatus,
      reasonCode: listenerStatus === "READY" ? "listeners_bound" : "listeners_missing",
      count: listenerStatus === "READY" ? 1 : 0,
    });
    return evaluateReadiness({ ...mp.snapshot(), nowMonoMs: t });
  }
  const bad = reportAt(1000, "NOT_READY");
  const evBad = evaluateEvidence(bad);
  assert.equal(evBad.leaves.windowsWintun.source, "not_run");
  assert.equal(evBad.leaves.windowsWintun.trusted, true);
  assert.equal(evBad.leaves.androidVpn.trusted, true);
  assert.equal(evBad.leaves.takeover.trusted, true);
  assert.equal(evBad.leaves.dns.trusted, true);
  assert.equal(evBad.paths.service_behind_nat.trusted, true);
  assert.equal(evBad.paths.service_behind_nat.status, "NOT_READY");

  const eng = engine(); // fireHold 1000, clearHold 3000
  eng.step({ report: bad, nowMonoMs: 1000 });
  const fired = eng.step({ report: reportAt(2000, "NOT_READY"), nowMonoMs: 2000 });
  assert.equal(fired.fired.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true);
  eng.step({ report: reportAt(3000, "READY"), nowMonoMs: 3000 });
  const mid = eng.step({ report: reportAt(5999, "READY"), nowMonoMs: 5999 });
  assert.equal(mid.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true);
  const cleared = eng.step({ report: reportAt(6000, "READY"), nowMonoMs: 6000 });
  assert.equal(cleared.cleared.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true);
  assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), false);
  const later = eng.step({ report: reportAt(8000, "READY"), nowMonoMs: 8000 });
  assert.equal(later.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), false);
});

test("r11: R5-G1 fixture computed-N/A stays untrusted; required marked N/A is invalid; illegal context is rejected", () => {
  const independent = { status: "READY", reasonCode: "authorized_reachability_ok", source: "authorized_reachability" };
  const fixtureNa = reportOf({
    mode: "fixed-port",
    reachability: independent,
    datapath: {
      takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "mode_fixed_port", source: "in_process" },
      dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode", source: "fixture" },
    },
  });
  const evF = evaluateEvidence(fixtureNa);
  assert.equal(evF.leaves.dns.expectedApplicability, "not_applicable");
  assert.equal(evF.leaves.dns.valid, true);
  assert.equal(evF.leaves.dns.trusted, false);
  assert.equal(evF.paths.dns.trusted, false);
  assert.equal(healthVerdict(fixtureNa).reasonCode, "layer_evidence_not_in_process");

  const requiredAsNa = reportOf({
    reachability: independent,
    datapath: { takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "mode_fixed_port", source: "in_process" } },
  });
  const evR = evaluateEvidence(requiredAsNa);
  assert.equal(evR.leaves.takeover.expectedApplicability, "required");
  assert.equal(evR.leaves.takeover.valid, false);
  assert.equal(healthVerdict(requiredAsNa).reasonCode, "applicability_invalid");
  const requiredAsNaNotRun = reportOf({
    reachability: independent,
    datapath: { dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode", source: "not_run" } },
  });
  assert.equal(evaluateEvidence(requiredAsNaNotRun).leaves.dns.valid, false);
  assert.equal(healthVerdict(requiredAsNaNotRun).reasonCode, "applicability_invalid");

  for (const [label, over] of [
    ["missing role", { role: undefined, reachability: independent }],
    ["illegal mode", { mode: "FIXED-PORT", reachability: independent }],
    ["illegal platform", { platform: "LINUX", reachability: independent }],
    ["missing platform", { platform: undefined, reachability: independent }],
  ]) {
    const r = reportOf(over);
    if (over.role === undefined) delete r.role;
    if (over.platform === undefined) delete r.platform;
    const ev = evaluateEvidence(r);
    assert.equal(ev.report.contextOk, false, label);
    assert.equal(ev.report.reason, "context_invalid", label);
    assert.equal(ev.paths.service_behind_nat.trusted, false, label);
    const v = healthVerdict(r);
    assert.equal(v.healthy, false, label);
    assert.equal(v.reasonCode, "context_invalid", label);
    const eng = engine();
    eng.step({ report: r, nowMonoMs: 0 });
    const last = eng.step({ report: r, nowMonoMs: 1_000 });
    assert.equal(last.fired.length, 0, label);
    assert.equal(eng.firing().includes("e2e_healthy"), false, label);
  }
});


function snapshotFacts(ctx, extra = {}) {
  return {
    ownerGeneration: 1,
    heartbeatSec: 30,
    heartbeatValidated: true,
    requiredPeersDefined: true,
    requiredPeersAllEstablished: true,
    outboundEstablishedCount: 1,
    inboundEstablishedCount: 1,
    listenerCount: 1,
    producer: { static: { status: "READY", reasonCode: "config_loaded", observedAtMonoMs: 1000, expiresAtMonoMs: 61000, ownerGeneration: 1 } },
    ...ctx,
    ...extra,
  };
}

function snapshotReadyReport(ctx, nowMonoMs, extraFacts = {}) {
  const snap = buildInProcessSnapshot(snapshotFacts(ctx, extraFacts), nowMonoMs);
  return evaluateReadiness({ ...snap, nowMonoMs });
}

test("r11: R6-G1 snapshot 16/16 and memoryProducer-after-liveness 16/16 are anchored; failClosed is not", () => {
  const combos = [];
  for (const role of DIAG_ROLES) {
    for (const mode of DIAG_MODES) {
      for (const platform of DIAG_PLATFORMS) combos.push({ role, mode, platform });
    }
  }
  let snapAnchored = 0;
  let mpAnchored = 0;
  let mpUnobservedUnanchored = 0;
  for (const ctx of combos) {
    const snap = snapshotReadyReport(ctx, 1000);
    const evS = evaluateEvidence(snap);
    assert.equal(evS.report.anchored, true, `snapshot ${ctx.role}/${ctx.mode}/${ctx.platform}`);
    snapAnchored += 1;

    const mp = createMemoryProducer({ ownerGeneration: 1, heartbeatSec: 30, heartbeatValidated: true, nowMonoMs: 1000, ...ctx });
    const before = evaluateReadiness({ ...mp.snapshot(), nowMonoMs: 1000 });
    const evB = evaluateEvidence(before);
    assert.equal(evB.report.anchored, false, `mp unobserved liveness ${ctx.role}/${ctx.mode}/${ctx.platform}`);
    mpUnobservedUnanchored += 1;
    for (const [id, leaf] of Object.entries(evB.leaves)) {
      if (id === "reachability") continue;
      if (leaf.expectedApplicability === "not_applicable") {
        assert.equal(leaf.trusted, false, `unobserved NA ${id} ${ctx.role}/${ctx.mode}/${ctx.platform}`);
      }
    }

    mp.observe("liveness", { status: "READY", reasonCode: "process_handler_ok" });
    const after = evaluateReadiness({ ...mp.snapshot(), nowMonoMs: 1000 });
    const evA = evaluateEvidence(after);
    assert.equal(evA.report.anchored, true, `mp after liveness ${ctx.role}/${ctx.mode}/${ctx.platform}`);
    mpAnchored += 1;
  }
  assert.equal(snapAnchored, 16);
  assert.equal(mpAnchored, 16);
  assert.equal(mpUnobservedUnanchored, 16);

  for (const reasonCode of ["internal_error", "unspecified"]) {
    const fc = failClosedReport({ reasonCode });
    const ev = evaluateEvidence(fc);
    assert.equal(ev.report.production, true, reasonCode);
    assert.equal(ev.report.contextOk, true, reasonCode);
    assert.equal(Number.isInteger(fc.ownerGeneration), false, reasonCode);
    assert.notEqual(ev.leaves.liveness.source, "in_process", reasonCode);
    assert.equal(ev.report.anchored, false, reasonCode);
    assert.equal(ev.report.reason, "context_unanchored", reasonCode);
    assert.equal(ev.leaves.dns.expectedApplicability, "not_applicable", reasonCode);
    assert.equal(ev.leaves.dns.trusted, false, reasonCode);
    assert.equal(ev.paths.dns.trusted, false, reasonCode);
  }
  console.log(JSON.stringify({ anchoredSnapshots: snapAnchored, anchoredMemoryAfterLiveness: mpAnchored, unanchoredMemoryBeforeLiveness: mpUnobservedUnanchored, failClosed: 2 }));
});

test("r11: R6-G1 failClosedReport must not clear a fired dns alert for edge or gate", () => {
  const cases = [];
  for (const role of ["edge", "gate"]) {
    for (const reasonCode of ["internal_error", "unspecified"]) {
      cases.push({ role, reasonCode });
    }
  }
  const clearHold = 3_000;
  const holds = 6;
  for (const { role, reasonCode } of cases) {
    const label = `${role}/${reasonCode}`;
    const fireFacts = snapshotFacts(
      { role, mode: "system-forward", platform: "linux" },
      { takeoverRefused: true, dnsListening: false, dnsHijacked: false },
    );
    const fireRep = evaluateReadiness({ ...buildInProcessSnapshot(fireFacts, 0), nowMonoMs: 0 });
    const evFire = evaluateEvidence(fireRep);
    assert.equal(evFire.report.anchored, true, label + " fire anchored");
    assert.equal(evFire.leaves.dns.expectedApplicability, "required", label);
    assert.equal(evFire.leaves.dns.status, "NOT_READY", label + " " + evFire.leaves.dns.status + "/" + evFire.leaves.dns.reasonCode);
    assert.equal(evFire.paths.dns.trusted, true, label);
    const eng = engine();
    eng.step({ report: fireRep, nowMonoMs: 0 });
    const fired = eng.step({ report: evaluateReadiness({ ...buildInProcessSnapshot(fireFacts, 1_000), nowMonoMs: 1_000 }), nowMonoMs: 1_000 });
    assert.equal(fired.fired.some((e) => e.ruleId === "path_not_ready:dns"), true, label + " fired");
    const fc = failClosedReport({ reasonCode });
    const start = 2_000;
    const end = start + holds * clearHold;
    for (let t = start; t <= end; t += clearHold) {
      const step = eng.step({ report: fc, nowMonoMs: t });
      assert.equal(step.cleared.some((e) => e.ruleId === "path_not_ready:dns"), false, `${label} cleared@${t}`);
      assert.equal(eng.firing().includes("path_not_ready:dns"), true, `${label} firing@${t}`);
    }
    const last = eng.step({ report: fc, nowMonoMs: end + clearHold });
    assert.equal(last.cleared.length === 0 || !last.cleared.some((e) => e.ruleId === "path_not_ready:dns"), true, label + " final");
    assert.equal(eng.firing().includes("path_not_ready:dns"), true, label + " still firing after 6 clearHolds");
  }
  console.log(JSON.stringify({ failClosedLifecycleCases: cases.length, holdsPerCase: holds }));
});

test("r11: R6-G1 ownerGeneration null cannot clear via computed not_applicable leaves", () => {
  const dnsFail = reportOf({
    mode: "system-forward",
    platform: "linux",
    datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready", source: "in_process" } },
  });
  const legalNa = reportOf({
    mode: "fixed-port",
    platform: "linux",
    datapath: {
      takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "mode_fixed_port", source: "not_run" },
      dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode", source: "not_run" },
    },
  });
  legalNa.ownerGeneration = null;
  const ev = evaluateEvidence(legalNa);
  assert.equal(ev.report.contextOk, true);
  assert.equal(ev.report.production, true);
  assert.equal(ev.report.anchored, false);
  assert.equal(ev.report.reason, "context_unanchored");
  assert.equal(ev.leaves.dns.expectedApplicability, "not_applicable");
  assert.equal(ev.leaves.dns.trusted, false);
  assert.equal(ev.paths.dns.trusted, false);

  const eng = engine();
  eng.step({ report: dnsFail, nowMonoMs: 0 });
  eng.step({ report: dnsFail, nowMonoMs: 1_000 });
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);
  eng.step({ report: legalNa, nowMonoMs: 2_000 });
  const still = eng.step({ report: legalNa, nowMonoMs: 5_000 });
  assert.equal(still.cleared.length, 0);
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);
});

test("r11: R6-G1 memoryProducer after liveness still clears in all 16 combos; unobserved liveness cannot", () => {
  const combos = [];
  for (const role of DIAG_ROLES) {
    for (const mode of DIAG_MODES) {
      for (const platform of DIAG_PLATFORMS) combos.push({ role, mode, platform });
    }
  }
  let cleared = 0;
  for (const ctx of combos) {
    const mp = createMemoryProducer({ ownerGeneration: 1, heartbeatSec: 30, heartbeatValidated: true, nowMonoMs: 0, ...ctx });
    function reportAt(t, listenerStatus, { observeLiveness = true } = {}) {
      mp.setNow(t);
      if (observeLiveness) mp.observe("liveness", { status: "READY", reasonCode: "process_handler_ok" });
      mp.observe("static", { status: "READY", reasonCode: "config_loaded" });
      mp.observe("session", { status: "READY", reasonCode: "session_established", outboundEstablishedCount: 1, inboundEstablishedCount: 1 });
      mp.observe("listeners", {
        status: listenerStatus,
        reasonCode: listenerStatus === "READY" ? "listeners_bound" : "listeners_missing",
        count: listenerStatus === "READY" ? 1 : 0,
      });
      for (const kind of ["takeover", "dns", "windowsWintun", "androidVpn"]) {
        if (expectedApplicability(kind, ctx) === "required") {
          mp.observe(kind, { status: "READY", reasonCode: "ok" });
        }
      }
      return evaluateReadiness({ ...mp.snapshot(), nowMonoMs: t });
    }

    const engBlocked = engine();
    const unobs = reportAt(0, "NOT_READY", { observeLiveness: false });
    const evU = evaluateEvidence(unobs);
    assert.equal(evU.report.anchored, false, JSON.stringify(ctx) + " unobs");
    for (const leaf of evU.paths.service_behind_nat.leaves) {
      if (leaf.expectedApplicability === "not_applicable") {
        assert.equal(leaf.trusted, false, JSON.stringify(ctx) + " " + leaf.field);
      }
    }
    engBlocked.step({ report: unobs, nowMonoMs: 0 });
    engBlocked.step({ report: reportAt(1_000, "NOT_READY", { observeLiveness: false }), nowMonoMs: 1_000 });
    // may or may not fire service path (listeners is required in_process NOT_READY so conservative fire can still happen)
    engBlocked.step({ report: reportAt(2_000, "READY", { observeLiveness: false }), nowMonoMs: 2_000 });
    const blocked = engBlocked.step({ report: reportAt(5_000, "READY", { observeLiveness: false }), nowMonoMs: 5_000 });
    if (engBlocked.firing().includes("path_not_ready:service_behind_nat")) {
      assert.equal(blocked.cleared.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), false, JSON.stringify(ctx) + " unobs must not clear via NA");
    }

    const mp2 = createMemoryProducer({ ownerGeneration: 1, heartbeatSec: 30, heartbeatValidated: true, nowMonoMs: 0, ...ctx });
    function reportAt2(t, listenerStatus) {
      mp2.setNow(t);
      mp2.observe("liveness", { status: "READY", reasonCode: "process_handler_ok" });
      mp2.observe("static", { status: "READY", reasonCode: "config_loaded" });
      mp2.observe("session", { status: "READY", reasonCode: "session_established", outboundEstablishedCount: 1, inboundEstablishedCount: 1 });
      mp2.observe("listeners", {
        status: listenerStatus,
        reasonCode: listenerStatus === "READY" ? "listeners_bound" : "listeners_missing",
        count: listenerStatus === "READY" ? 1 : 0,
      });
      for (const kind of ["takeover", "dns", "windowsWintun", "androidVpn"]) {
        if (expectedApplicability(kind, ctx) === "required") {
          mp2.observe(kind, { status: "READY", reasonCode: "ok" });
        }
      }
      return evaluateReadiness({ ...mp2.snapshot(), nowMonoMs: t });
    }
    const eng = engine();
    const bad0 = reportAt2(0, "NOT_READY");
    assert.equal(evaluateEvidence(bad0).report.anchored, true, JSON.stringify(ctx) + " after liveness");
    eng.step({ report: bad0, nowMonoMs: 0 });
    const fired = eng.step({ report: reportAt2(1_000, "NOT_READY"), nowMonoMs: 1_000 });
    assert.equal(fired.fired.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true, JSON.stringify(ctx) + " fire");
    eng.step({ report: reportAt2(2_000, "READY"), nowMonoMs: 2_000 });
    const mid = eng.step({ report: reportAt2(4_999, "READY"), nowMonoMs: 4_999 });
    assert.equal(mid.cleared.length, 0, JSON.stringify(ctx) + " mid");
    const ok = eng.step({ report: reportAt2(5_000, "READY"), nowMonoMs: 5_000 });
    assert.equal(ok.cleared.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true, JSON.stringify(ctx) + " clear");
    cleared += 1;
  }
  assert.equal(cleared, 16);
  console.log(JSON.stringify({ memoryProducerLifecycleClears: cleared, contexts: combos.length }));
});

test("r11: R6-G1 an already-anchored legal system-forward to fixed-port switch still clears dns", () => {
  const dnsFail = reportOf({
    role: "edge",
    mode: "system-forward",
    platform: "linux",
    datapath: { dns: { status: "NOT_READY", reasonCode: "dns_not_ready", source: "in_process" } },
  });
  const switched = reportOf({
    role: "edge",
    mode: "fixed-port",
    platform: "linux",
    datapath: {
      takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "mode_fixed_port", source: "not_run" },
      dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode", source: "not_run" },
    },
  });
  const ev = evaluateEvidence(switched);
  assert.equal(ev.report.anchored, true);
  assert.equal(ev.leaves.dns.trusted, true);
  assert.equal(ev.paths.dns.trusted, true);
  assert.equal(ev.paths.dns.applicability, "not_applicable");
  const eng = engine();
  eng.step({ report: dnsFail, nowMonoMs: 0 });
  eng.step({ report: dnsFail, nowMonoMs: 1_000 });
  assert.equal(eng.firing().includes("path_not_ready:dns"), true);
  eng.step({ report: switched, nowMonoMs: 2_000 });
  const mid = eng.step({ report: switched, nowMonoMs: 4_999 });
  assert.equal(mid.cleared.length, 0);
  const cleared = eng.step({ report: switched, nowMonoMs: 5_000 });
  assert.equal(cleared.cleared.some((e) => e.ruleId === "path_not_ready:dns"), true);
});


test("r11: R7-P3a ownerGeneration uses isSafeNonNegInt; 0 anchors, out-of-range values do not", () => {
  function reportWithOwner(owner) {
    const r = reportOf({
      role: "edge",
      mode: "fixed-port",
      platform: "linux",
      datapath: {
        takeover: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "mode_fixed_port", source: "not_run" },
        dns: { applicability: "not_applicable", status: "UNKNOWN", reasonCode: "dns_not_in_mode", source: "not_run" },
      },
    });
    r.ownerGeneration = owner;
    return r;
  }
  const ev0 = evaluateEvidence(reportWithOwner(0));
  assert.equal(ev0.report.anchored, true);
  assert.equal(ev0.leaves.dns.trusted, true);
  const ev1 = evaluateEvidence(reportWithOwner(1));
  assert.equal(ev1.report.anchored, true);
  const positives = 2;
  const negatives = [];
  for (const bad of [-1, 2 ** 60, Number.NaN, "2", 2.5, null, undefined]) {
    const ev = evaluateEvidence(reportWithOwner(bad));
    assert.equal(ev.report.anchored, false, String(bad));
    assert.equal(ev.report.reason, "context_unanchored", String(bad));
    assert.equal(ev.leaves.dns.trusted, false, String(bad));
    negatives.push(bad === undefined ? "undefined" : String(bad));
  }
  console.log(JSON.stringify({ p3aPositives: positives, p3aNegatives: negatives.length, p3aNegativeValues: negatives }));
});

test("R8-O1: sf/windows and sf/android service_behind_nat fires then clears after snapshot recovery", () => {
  const combos = [];
  for (const role of DIAG_ROLES) {
    for (const mode of DIAG_MODES) {
      for (const platform of DIAG_PLATFORMS) combos.push({ role, mode, platform });
    }
  }

  function factsBase(ctx, t, extra = {}) {
    return {
      ownerGeneration: 2,
      heartbeatSec: 30,
      heartbeatValidated: true,
      requiredPeersDefined: true,
      requiredPeersAllEstablished: true,
      outboundEstablishedCount: 1,
      inboundEstablishedCount: 1,
      listenerCount: 2,
      takeoverApplied: true,
      dnsListening: true,
      dnsHijacked: true,
      producer: {
        static: { status: "READY", reasonCode: "config_loaded", observedAtMonoMs: t, expiresAtMonoMs: t + 60_000, ownerGeneration: 2, generation: 1 },
        session: { observedAtMonoMs: t, expiresAtMonoMs: t + 60_000, ownerGeneration: 2, generation: 1 },
      },
      ...ctx,
      ...extra,
    };
  }

  function reportAt(ctx, t, bad) {
    const extra = bad
      ? (ctx.role === "gate"
        ? { inboundEstablishedCount: 0, takeoverRefused: ctx.mode === "system-forward" }
        : { requiredPeersAllEstablished: false, requiredPeersAnyMissing: true, takeoverRefused: ctx.mode === "system-forward" })
      : {};
    const snap = buildInProcessSnapshot(factsBase(ctx, t, extra), t);
    return evaluateReadiness({ ...snap, nowMonoMs: t });
  }

  let cleared = 0;
  const stuck = [];
  for (const ctx of combos) {
    const eng = engine();
    const bad0 = reportAt(ctx, 0, true);
    const evBad = evaluateEvidence(bad0);
    assert.equal(evBad.paths.service_behind_nat.status, "NOT_READY", JSON.stringify(ctx) + " bad path");
    eng.step({ report: bad0, nowMonoMs: 0 });
    const fired = eng.step({ report: reportAt(ctx, 1_000, true), nowMonoMs: 1_000 });
    assert.equal(fired.fired.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true, JSON.stringify(ctx) + " fire");
    const good = reportAt(ctx, 2_000, false);
    const evGood = evaluateEvidence(good);
    assert.equal(evGood.paths.service_behind_nat.trusted, true, JSON.stringify(ctx) + " good trusted");
    assert.equal(evGood.paths.service_behind_nat.status, "READY", JSON.stringify(ctx) + " good path READY");
    eng.step({ report: good, nowMonoMs: 2_000 });
    const mid = eng.step({ report: reportAt(ctx, 4_999, false), nowMonoMs: 4_999 });
    assert.equal(mid.cleared.length, 0, JSON.stringify(ctx) + " mid");
    const ok = eng.step({ report: reportAt(ctx, 5_000, false), nowMonoMs: 5_000 });
    const did = ok.cleared.some((e) => e.ruleId === "path_not_ready:service_behind_nat");
    if (!did) stuck.push({ ...ctx, firing: eng.firing(), path: evGood.paths.service_behind_nat.status });
    assert.equal(did, true, JSON.stringify(ctx) + " clear");
    assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), false, JSON.stringify(ctx) + " after clear");
    cleared += 1;
  }
  assert.equal(cleared, 16);
  assert.equal(stuck.length, 0);
  console.log(JSON.stringify({ r8o1SnapshotClears: cleared, stuck }));
});

test("R8-O1: explicit windowsWintun or androidVpn NOT_READY does not clear when only session recovers", () => {
  for (const [platform, kind, reason] of [
    ["windows", "windowsWintun", "wintun_official_assets_missing"],
    ["android", "androidVpn", "android_vpn_not_ready"],
  ]) {
    const eng = engine();
    const bad = reportOf({
      mode: "system-forward",
      platform,
      session: leaf({ status: "NOT_READY", reasonCode: "session_disconnected", inboundEstablishedCount: 0 }),
      datapath: {
        takeover: { status: "READY", reasonCode: "takeover_applied", source: "in_process" },
        [kind]: { applicability: "required", status: "NOT_READY", reasonCode: reason, source: "in_process" },
      },
    });
    eng.step({ report: bad, nowMonoMs: 0 });
    const fired = eng.step({ report: bad, nowMonoMs: 1_000 });
    assert.equal(fired.fired.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), true, platform + " fire");
    const sessionOkStillVpnDown = reportOf({
      mode: "system-forward",
      platform,
      datapath: {
        takeover: { status: "READY", reasonCode: "takeover_applied", source: "in_process" },
        [kind]: { applicability: "required", status: "NOT_READY", reasonCode: reason, source: "in_process" },
      },
    });
    const ev = evaluateEvidence(sessionOkStillVpnDown);
    assert.equal(ev.paths.service_behind_nat.status, "NOT_READY", platform + " still NOT_READY");
    eng.step({ report: sessionOkStillVpnDown, nowMonoMs: 2_000 });
    const late = eng.step({ report: sessionOkStillVpnDown, nowMonoMs: 5_000 });
    assert.equal(late.cleared.some((e) => e.ruleId === "path_not_ready:service_behind_nat"), false, platform + " must not clear");
    assert.equal(eng.firing().includes("path_not_ready:service_behind_nat"), true, platform + " still firing");
  }
});
