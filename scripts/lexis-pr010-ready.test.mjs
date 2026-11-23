/**
 * PR-010 first-batch in-memory / synthetic tests.
 * No real server, bind, connect, DNS, takeover, agent main, or config-file reads.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import {
  SCHEMA,
  evaluateReadiness,
  httpReadyPayload,
  ttlMsFromHeartbeatSec,
  heartbeatValidated,
  summarizeOutbound,
  buildInProcessSnapshot,
  createMemoryProducer,
  sanitizeReason,
  reportContextFromStartedConfig,
  interpretTakeoverScriptResult,
} from "./lexis-readiness.mjs";
import { handleStatusRequest } from "./lexis-pr010-ready-http.mjs";
import { metricsAllowed, resolveStatusListen, loopbackHost } from "./lexis-status-auth.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const AGENT = resolve(HERE, "../public/agent/lexis-agent.mjs");

function leaf(status, reasonCode, extra = {}) {
  return {
    status,
    reasonCode,
    observedAtMonoMs: 1_000,
    expiresAtMonoMs: 31_000,
    ownerGeneration: 1,
    generation: 1,
    source: "in_process",
    ...extra,
  };
}

function baseInput(over = {}) {
  return {
    nowMonoMs: 2_000,
    evidenceClass: "IN_PROCESS",
    ownerGeneration: 1,
    configGeneration: 1,
    role: "edge",
    mode: "fixed-port",
    platform: "linux",
    heartbeatSec: 15,
    heartbeatValidated: true,
    liveness: leaf("READY", "process_handler_ok"),
    static: leaf("READY", "config_loaded"),
    session: leaf("READY", "session_established"),
    datapath: {
      listeners: leaf("READY", "listeners_bound", { count: 1 }),
      takeover: leaf("UNKNOWN", "mode_fixed_port"),
      dns: leaf("UNKNOWN", "dns_not_in_mode"),
    },
    reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run" }),
    ...over,
  };
}

function mockRes() {
  return {
    code: 0,
    headers: {},
    body: "",
    writeHead(code, headers) {
      this.code = code;
      this.headers = headers || {};
    },
    end(chunk) {
      this.body = chunk == null ? "" : String(chunk);
    },
  };
}

function dispatch(req, ctx) {
  const res = mockRes();
  const meta = handleStatusRequest(req, res, ctx);
  return { res, meta };
}

test("TTL derives from heartbeat; default 30s; no new required key", () => {
  assert.equal(ttlMsFromHeartbeatSec(undefined, { validated: false }), 30_000);
  assert.equal(ttlMsFromHeartbeatSec(15, { validated: true }), 30_000);
  assert.equal(ttlMsFromHeartbeatSec(5, { validated: true }), 30_000);
  assert.equal(ttlMsFromHeartbeatSec(120, { validated: true }), 240_000);
  assert.equal(heartbeatValidated(15), true);
  assert.equal(heartbeatValidated(4), false);
  assert.equal(heartbeatValidated(121), false);
  assert.equal(ttlMsFromHeartbeatSec(120, { validated: false }), 30_000);
});

test("P1: A-D positive and production E NOT_RUN aggregate UNKNOWN 503 not READY", () => {
  const report = evaluateReadiness(baseInput());
  assert.equal(report.schema, SCHEMA);
  assert.equal(report.evidenceClass, "IN_PROCESS");
  assert.equal(report.liveness.status, "READY");
  assert.equal(report.reachability.status, "UNKNOWN");
  assert.equal(report.reachability.reasonCode, "NOT_RUN");
  assert.equal(report.layerAggregate.status, "UNKNOWN");
  assert.equal(report.aggregate.status, "UNKNOWN");
  assert.equal(report.aggregate.ready, false);
  const http = httpReadyPayload(report);
  assert.equal(http.status, 503);
  assert.equal(http.body.aggregate.ready, false);
});

test("P1: observed session NOT_READY beats E UNKNOWN (fixes prior example)", () => {
  const report = evaluateReadiness(
    baseInput({
      session: leaf("NOT_READY", "session_closed"),
      reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run" }),
    }),
  );
  assert.equal(report.session.status, "NOT_READY");
  assert.equal(report.reachability.status, "UNKNOWN");
  assert.equal(report.layerAggregate.status, "NOT_READY");
  assert.equal(report.aggregate.status, "NOT_READY");
  assert.equal(report.aggregate.ready, false);
  assert.equal(report.aggregate.reasonCode, "layer_not_ready");
  assert.equal(httpReadyPayload(report).status, 503);
});

test("P1: system-forward takeover refused is required NOT_READY, cannot be N/A", () => {
  const report = evaluateReadiness(
    baseInput({
      mode: "system-forward",
      session: leaf("NOT_READY", "session_never_started"),
      datapath: {
        listeners: leaf("UNKNOWN", "listeners_unknown"),
        takeover: leaf("NOT_READY", "takeover_refused", { applicability: "not_applicable" }),
        dns: leaf("NOT_READY", "dns_refused_with_takeover"),
      },
    }),
  );
  assert.equal(report.datapath.takeover.applicability, "required");
  assert.equal(report.datapath.takeover.status, "NOT_READY");
  assert.equal(report.datapath.takeover.reasonCode, "takeover_refused");
  assert.equal(report.aggregate.status, "NOT_READY");
});

test("missing/unknown status or missing times are UNKNOWN, not READY", () => {
  const missing = evaluateReadiness({ nowMonoMs: 2_000, evidenceClass: "IN_PROCESS", ownerGeneration: 1 });
  assert.equal(missing.liveness.status, "UNKNOWN");
  assert.equal(missing.aggregate.ready, false);
  const badStatus = evaluateReadiness(
    baseInput({ liveness: leaf("YES", "process_handler_ok") }),
  );
  assert.notEqual(badStatus.liveness.status, "READY");
  const noTime = evaluateReadiness(
    baseInput({
      liveness: { status: "READY", reasonCode: "process_handler_ok", ownerGeneration: 1, source: "in_process" },
    }),
  );
  assert.equal(noTime.liveness.status, "UNKNOWN");
});

test("GET does not renew leaf observed/expires on the same frozen snapshot", () => {
  const snapshot = baseInput({
    session: leaf("NOT_READY", "session_closed"),
  });
  const first = evaluateReadiness(snapshot);
  const ctx = { config: { statusHost: "127.0.0.1" }, snapshot, nowMonoMs: 2_000 };
  const a = dispatch({ method: "GET", url: "/ready", headers: {} }, ctx);
  const b = dispatch({ method: "GET", url: "/ready", headers: {} }, { ...ctx, nowMonoMs: 9_000 });
  const bodyA = JSON.parse(a.res.body);
  const bodyB = JSON.parse(b.res.body);
  assert.equal(bodyA.session.observedAtMonoMs, snapshot.session.observedAtMonoMs);
  assert.equal(bodyB.session.observedAtMonoMs, snapshot.session.observedAtMonoMs);
  assert.equal(bodyA.session.expiresAtMonoMs, snapshot.session.expiresAtMonoMs);
  assert.equal(bodyB.session.expiresAtMonoMs, snapshot.session.expiresAtMonoMs);
  assert.equal(bodyA.session.observedAtMonoMs, first.session.observedAtMonoMs);
  assert.equal(a.res.code, 503);
  assert.equal(b.res.code, 503);
});

test("now == expires expires positive evidence; close fact stays NOT_READY", () => {
  const expiredReady = evaluateReadiness(
    baseInput({
      nowMonoMs: 31_000,
      liveness: leaf("READY", "process_handler_ok"),
    }),
  );
  assert.equal(expiredReady.liveness.status, "UNKNOWN");
  assert.equal(expiredReady.liveness.reasonCode, "evidence_expired");
  const expiredClose = evaluateReadiness(
    baseInput({
      nowMonoMs: 31_000,
      session: leaf("NOT_READY", "session_closed"),
    }),
  );
  assert.equal(expiredClose.session.status, "NOT_READY");
  assert.equal(expiredClose.aggregate.status, "NOT_READY");
});

test("wall-clock rollback is display-only and does not change status", () => {
  const a = evaluateReadiness(baseInput({ observedAtWall: "2026-11-16T01:00:00+08:00" }));
  const b = evaluateReadiness(baseInput({ observedAtWall: "2026-11-15T01:00:00+08:00" }));
  assert.equal(a.aggregate.status, b.aggregate.status);
  assert.equal(a.liveness.status, b.liveness.status);
  assert.equal(a.observedAtWall, "2026-11-16T01:00:00+08:00");
  assert.equal(b.observedAtWall, "2026-11-15T01:00:00+08:00");
});

test("invalid mono, negative age, and missing clock are not READY", () => {
  const badNow = evaluateReadiness(baseInput({ nowMonoMs: -1 }));
  assert.notEqual(badNow.liveness.status, "READY");
  assert.ok(["UNKNOWN", "NOT_READY"].includes(badNow.aggregate.status));
  const future = evaluateReadiness(
    baseInput({
      nowMonoMs: 500,
      liveness: leaf("READY", "process_handler_ok", { observedAtMonoMs: 1_000, expiresAtMonoMs: 31_000 }),
    }),
  );
  assert.equal(future.liveness.status, "UNKNOWN");
  assert.equal(future.liveness.reasonCode, "negative_age");
  const nan = evaluateReadiness(baseInput({ nowMonoMs: Number.NaN }));
  assert.notEqual(nan.liveness.status, "READY");
});

test("cross-owner and rebuilt owner drop old success; close stays until new generation", () => {
  const lateSuccess = evaluateReadiness(
    baseInput({
      ownerGeneration: 2,
      liveness: leaf("READY", "process_handler_ok", { ownerGeneration: 1 }),
      session: leaf("NOT_READY", "session_closed", { ownerGeneration: 2 }),
    }),
  );
  assert.equal(lateSuccess.liveness.status, "UNKNOWN");
  assert.equal(lateSuccess.liveness.reasonCode, "cross_owner");
  assert.equal(lateSuccess.session.status, "NOT_READY");
  assert.equal(lateSuccess.aggregate.status, "NOT_READY");
  const newOwner = evaluateReadiness(
    baseInput({
      ownerGeneration: 3,
      session: leaf("READY", "session_established", { ownerGeneration: 1 }),
    }),
  );
  assert.equal(newOwner.session.status, "UNKNOWN");
  assert.equal(newOwner.session.reasonCode, "cross_owner");
});

test("outbound pending is not established; gate inbound is listed separately", () => {
  const sums = summarizeOutbound([{ state: "pending" }, { state: "pending" }, { state: "established" }]);
  assert.equal(sums.outboundEstablishedCount, 1);
  assert.equal(sums.outboundPendingCount, 2);
  const snap = buildInProcessSnapshot(
    {
      ownerGeneration: 1,
      role: "gate",
      mode: "fixed-port",
      platform: "linux",
      heartbeatSec: 15,
      heartbeatValidated: true,
      inboundEstablishedCount: 0,
      outboundEstablishedCount: 0,
      outboundPendingCount: 2,
      listenerCount: 1,
      requiredPeersDefined: false,
    },
    5_000,
  );
  const report = evaluateReadiness(snap);
  assert.equal(report.session.status, "NOT_READY");
  assert.equal(report.session.reasonCode, "session_never_started");
  assert.equal(report.session.inboundEstablishedCount, 0);
  assert.equal(report.session.outboundPendingCount, 2);
  // R7-O1: listenerCount>0 is in-process proof; listeners are READY/listeners_bound.
  // Session remains NOT_READY (never started). This does not loosen the session assertion.
  assert.equal(report.datapath.listeners.status, "READY");
  assert.equal(report.datapath.listeners.reasonCode, "listeners_bound");
  assert.equal(report.datapath.listeners.count, 1);
  assert.notEqual(report.session.reasonCode, "listeners_missing");
  assert.equal(report.aggregate.status, "NOT_READY");
});

test("partial required-peer success is not full session READY", () => {
  const partial = evaluateReadiness(
    baseInput({
      session: leaf("UNKNOWN", "session_unknown", {
        outboundEstablishedCount: 1,
        outboundPendingCount: 1,
      }),
    }),
  );
  assert.notEqual(partial.session.status, "READY");
  const all = buildInProcessSnapshot(
    {
      ownerGeneration: 1,
      role: "edge",
      mode: "fixed-port",
      heartbeatSec: 15,
      heartbeatValidated: true,
      inboundEstablishedCount: 0,
      outboundEstablishedCount: 2,
      requiredPeersDefined: true,
      requiredPeersAllEstablished: true,
      producer: {
        session: { observedAtMonoMs: 5_000, expiresAtMonoMs: 35_000, ownerGeneration: 1, generation: 1 },
      },
    },
    5_000,
  );
  const readyC = evaluateReadiness(all);
  // Production E still forces UNKNOWN aggregate; layer C may be READY.
  assert.equal(readyC.session.status, "READY");
  assert.equal(readyC.aggregate.ready, false);
});

test("production E has no upgrade path; fixture sources cannot wash to product READY", () => {
  const tryUpgrade = evaluateReadiness(
    baseInput({
      evidenceClass: "IN_PROCESS",
      reachability: leaf("READY", "all_required_ready", { source: "fixture" }),
    }),
  );
  assert.equal(tryUpgrade.reachability.status, "UNKNOWN");
  assert.equal(tryUpgrade.reachability.reasonCode, "NOT_RUN");
  assert.equal(tryUpgrade.aggregate.ready, false);

  const fixtureAll = evaluateReadiness(
    baseInput({
      evidenceClass: "FIXTURE_ONLY",
      liveness: leaf("READY", "process_handler_ok", { source: "fixture" }),
      static: leaf("READY", "config_loaded", { source: "fixture" }),
      session: leaf("READY", "session_established", { source: "fixture" }),
      datapath: {
        listeners: leaf("READY", "listeners_bound", { source: "fixture", count: 1 }),
        takeover: leaf("UNKNOWN", "mode_fixed_port", { source: "fixture" }),
        dns: leaf("UNKNOWN", "dns_not_in_mode", { source: "fixture" }),
      },
      reachability: leaf("READY", "no_independent_evidence", { source: "fixture" }),
    }),
  );
  assert.equal(fixtureAll.evidenceClass, "FIXTURE_ONLY");
  assert.equal(fixtureAll.layerAggregate.status, "READY");
  assert.equal(fixtureAll.aggregate.ready, false);
  assert.equal(fixtureAll.aggregate.status, "UNKNOWN");
  assert.equal(fixtureAll.aggregate.reasonCode, "fixture_bound_not_product");
  assert.equal(httpReadyPayload(fixtureAll).status, 503);

  const washed = evaluateReadiness(
    baseInput({
      evidenceClass: "IN_PROCESS",
      liveness: leaf("READY", "process_handler_ok", { source: "fixture" }),
      static: leaf("READY", "config_loaded", { source: "fixture" }),
      session: leaf("READY", "session_established", { source: "fixture" }),
      datapath: {
        listeners: leaf("READY", "listeners_bound", { source: "fixture", count: 1 }),
        takeover: leaf("UNKNOWN", "mode_fixed_port", { source: "fixture" }),
        dns: leaf("UNKNOWN", "dns_not_in_mode", { source: "fixture" }),
      },
      reachability: leaf("READY", "no_independent_evidence", { source: "fixture" }),
    }),
  );
  // Production path forces E UNKNOWN so layer aggregate is not READY; class must not become a product READY.
  assert.equal(washed.aggregate.ready, false);
  assert.notEqual(washed.aggregate.status, "READY");
  assert.notEqual(httpReadyPayload(washed).status, 200);
});

test("unvalidated heartbeat must not endorse static READY", () => {
  const report = evaluateReadiness(
    baseInput({
      heartbeatValidated: false,
      heartbeatSec: 15,
      static: leaf("READY", "config_loaded"),
    }),
  );
  assert.equal(report.static.status, "UNKNOWN");
  assert.equal(report.static.reasonCode, "static_evidence_missing");
});

test("auth first: missing/wrong token 401 with no report; loopback and Bearer/query compatible", () => {
  const snapshot = baseInput({ session: leaf("NOT_READY", "session_closed") });
  const wide = { statusHost: "0.0.0.0", statusToken: "fixture-ready-token", link: { allowLan: true } };
  const clock = { nowMonoMs: snapshot.nowMonoMs };
  const miss = dispatch({ method: "GET", url: "/ready", headers: {} }, { config: wide, snapshot, ...clock });
  assert.equal(miss.res.code, 401);
  assert.equal(miss.meta.report, null);
  assert.equal(miss.res.body, "需要状态口令\n");
  assert.equal(miss.res.body.includes("session_closed"), false);
  assert.equal(miss.res.body.includes("NOT_READY"), false);

  const wrong = dispatch(
    { method: "GET", url: "/ready", headers: { authorization: "Bearer other-token-value" } },
    { config: wide, snapshot, ...clock },
  );
  assert.equal(wrong.res.code, 401);
  assert.equal(wrong.meta.report, null);

  const bearer = dispatch(
    { method: "GET", url: "/ready", headers: { authorization: "Bearer fixture-ready-token" } },
    { config: wide, snapshot, ...clock },
  );
  assert.equal(bearer.res.code, 503);
  const bearerBody = JSON.parse(bearer.res.body);
  assert.equal(bearerBody.aggregate.ready, false);
  assert.equal(bearerBody.session.status, "NOT_READY");

  const query = dispatch(
    { method: "GET", url: "/ready?token=fixture-ready-token", headers: {} },
    { config: wide, snapshot, ...clock },
  );
  assert.equal(query.res.code, 503);

  const loop = dispatch(
    { method: "GET", url: "/ready", headers: {} },
    { config: { statusHost: "127.0.0.1" }, snapshot, ...clock },
  );
  assert.equal(loop.res.code, 503);
  assert.equal(JSON.parse(loop.res.body).schema, SCHEMA);
});

test("non-GET is 405 after auth; unauthenticated POST is still 401 first", () => {
  const snapshot = baseInput();
  const wide = { statusHost: "0.0.0.0", statusToken: "fixture-ready-token", link: { allowLan: true } };
  const unauthPost = dispatch({ method: "POST", url: "/ready", headers: {} }, { config: wide, snapshot });
  assert.equal(unauthPost.res.code, 401);
  const post = dispatch(
    { method: "POST", url: "/ready", headers: { authorization: "Bearer fixture-ready-token" } },
    { config: wide, snapshot },
  );
  assert.equal(post.res.code, 405);
  assert.equal(post.res.headers.allow, "GET");
  assert.equal(post.meta.report, null);
});

test("health stays 200 {ok:true} without ready fields; clamp and metricsAllowed unchanged", () => {
  const health = dispatch(
    { method: "GET", url: "/health", headers: {} },
    { config: { statusHost: "0.0.0.0", link: { allowLan: true } }, snapshot: baseInput() },
  );
  assert.equal(health.res.code, 200);
  assert.deepEqual(JSON.parse(health.res.body), { ok: true });
  assert.equal(Object.keys(JSON.parse(health.res.body)).join(","), "ok");

  assert.equal(resolveStatusListen({ statusHost: "0.0.0.0" }), "127.0.0.1");
  assert.equal(loopbackHost("127.0.0.1"), true);
  const loop = metricsAllowed({ statusHost: "127.0.0.1" }, { headers: {} }, new URL("http://127.0.0.1/metrics"));
  const wideOpen = metricsAllowed(
    { statusHost: "0.0.0.0", link: { allowLan: true } },
    { headers: {} },
    new URL("http://127.0.0.1/metrics"),
  );
  const bearer = metricsAllowed(
    { statusHost: "0.0.0.0", statusToken: "fixture-ready-token", link: { allowLan: true } },
    { headers: { authorization: "Bearer fixture-ready-token" } },
    new URL("http://127.0.0.1/metrics"),
  );
  const queryToken = metricsAllowed(
    { statusHost: "0.0.0.0", statusToken: "fixture-ready-token", link: { allowLan: true } },
    { headers: {} },
    new URL("http://127.0.0.1/metrics?token=fixture-ready-token"),
  );
  assert.equal(loop, true);
  assert.equal(wideOpen, false);
  assert.equal(bearer, true);
  assert.equal(queryToken, true);
});

test("query cannot enable fixture or bypass auth; canaries do not appear in JSON", () => {
  const wide = { statusHost: "0.0.0.0", statusToken: "fixture-ready-token", link: { allowLan: true } };
  const snapshot = baseInput({
    session: leaf("NOT_READY", "session_closed"),
    token: "should-not-leak",
    endpoint: "203.0.113.8:443",
    stack: "Error: secret",
    extra: { password: "x" },
    liveness: leaf("READY", "not-a-real-reason", { token: "x", endpoint: "1.2.3.4" }),
  });
  const r = dispatch(
    {
      method: "GET",
      url: "/ready?fixture=1&evidenceClass=FIXTURE_ONLY&token=fixture-ready-token&ready=1&e=READY",
      headers: {},
    },
    { config: wide, snapshot, nowMonoMs: snapshot.nowMonoMs },
  );
  assert.equal(r.res.code, 503);
  const body = JSON.parse(r.res.body);
  const raw = r.res.body;
  assert.equal(body.evidenceClass, "IN_PROCESS");
  assert.equal(body.liveness.reasonCode, "unspecified");
  assert.equal(raw.includes("should-not-leak"), false);
  assert.equal(raw.includes("203.0.113.8"), false);
  assert.equal(raw.includes("not-a-real-reason"), false);
  assert.equal(raw.includes("password"), false);
  assert.equal("token" in body, false);
  assert.equal("endpoint" in body, false);
  assert.equal("stack" in body, false);
  assert.equal("extra" in body, false);
  assert.equal(sanitizeReason("not-a-real-reason"), "unspecified");
});

test("internal exception is 500 fail-closed JSON without original message or stack", () => {
  const snapshot = {
    get nowMonoMs() {
      throw new Error("secret-stack TOKEN=fixture-ready-token endpoint=203.0.113.8");
    },
    ownerGeneration: 1,
    evidenceClass: "IN_PROCESS",
  };
  const r = dispatch(
    { method: "GET", url: "/ready", headers: {} },
    { config: { statusHost: "127.0.0.1" }, snapshot },
  );
  assert.equal(r.res.code, 500);
  const body = JSON.parse(r.res.body);
  assert.equal(body.schema, SCHEMA);
  assert.equal(body.aggregate.ready, false);
  assert.equal(body.aggregate.reasonCode, "internal_error");
  assert.equal(r.res.body.includes("secret-stack"), false);
  assert.equal(r.res.body.includes("203.0.113.8"), false);
  assert.equal(r.res.body.includes("TOKEN="), false);
});

test("routing /ready has no reconnect/takeover/probe/write side effects; /metrics passthrough", () => {
  const side = { reconnect: 0, takeover: 0, probe: 0, write: 0 };
  const snapshot = baseInput({
    session: leaf("NOT_READY", "session_closed"),
    onEvaluate: () => {
      side.reconnect += 1;
    },
  });
  const r = dispatch(
    { method: "GET", url: "/ready", headers: {} },
    { config: { statusHost: "127.0.0.1" }, snapshot },
  );
  assert.equal(r.res.code, 503);
  assert.deepEqual(side, { reconnect: 0, takeover: 0, probe: 0, write: 0 });
  const metrics = dispatch(
    { method: "GET", url: "/metrics", headers: {} },
    { config: { statusHost: "127.0.0.1" }, snapshot },
  );
  assert.equal(metrics.meta.path, "passthrough");
  assert.equal(metrics.res.code, 0);
  assert.equal(metrics.res.body, "");
});

test("agent still serves health before auth and /ready after the same metricsAllowed gate; metric names unchanged", () => {
  const src = readFileSync(AGENT, "utf8");
  const healthAt = src.indexOf('url.pathname === "/health"');
  const authAt = src.indexOf("if (!metricsAllowed(config, req, url))");
  const readyAt = src.indexOf('url.pathname === "/ready"');
  const metricsAt = src.indexOf('url.pathname === "/metrics"');
  const htmlTitle = src.indexOf("<title>词隙客户端</title>");
  assert.ok(healthAt > 0 && authAt > healthAt && readyAt > authAt && metricsAt > readyAt && htmlTitle > metricsAt);
  assert.match(src, /lexis_up 1/);
  assert.match(src, /lexis_beats /);
  assert.match(src, /lexis_system_refused /);
  assert.match(src, /lexis_dns_hijacked /);
  assert.equal(src.includes("timingSafeEqual"), false);
  assert.ok(src.includes('from "../../scripts/lexis-status-auth.mjs"'));
  // Production adapter must not take fixture from query/env in the /ready block.
  const readyBlock = src.slice(readyAt, metricsAt);
  assert.equal(/process\.env/.test(readyBlock), false);
  assert.equal(/searchParams\.get\(\s*"fixture"/.test(readyBlock), false);
});


test("R10-F1: trusted in_process NOT_READY is not covered by fixture positive evidence", () => {
  const report = evaluateReadiness(
    baseInput({
      evidenceClass: "IN_PROCESS",
      liveness: leaf("READY", "process_handler_ok", { source: "fixture" }),
      session: leaf("NOT_READY", "session_closed", { source: "in_process" }),
      reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run" }),
    }),
  );
  assert.equal(report.session.status, "NOT_READY");
  assert.equal(report.session.source, "in_process");
  assert.equal(report.liveness.status, "READY");
  assert.equal(report.liveness.source, "fixture");
  assert.equal(report.layerAggregate.status, "NOT_READY");
  assert.equal(report.evidenceClass, "FIXTURE_ONLY");
  assert.equal(report.aggregate.status, "NOT_READY");
  assert.equal(report.aggregate.ready, false);
  assert.equal(report.aggregate.reasonCode, "layer_not_ready");
  assert.equal(httpReadyPayload(report).status, 503);
});

test("R10-F1: fixture-only failure is not treated as a trusted product NOT_READY", () => {
  const report = evaluateReadiness(
    baseInput({
      evidenceClass: "FIXTURE_ONLY",
      liveness: leaf("READY", "process_handler_ok", { source: "fixture" }),
      static: leaf("READY", "config_loaded", { source: "fixture" }),
      session: leaf("NOT_READY", "session_closed", { source: "fixture" }),
      datapath: {
        listeners: leaf("READY", "listeners_bound", { source: "fixture", count: 1 }),
        takeover: leaf("UNKNOWN", "mode_fixed_port", { source: "fixture" }),
        dns: leaf("UNKNOWN", "dns_not_in_mode", { source: "fixture" }),
      },
      reachability: leaf("READY", "no_independent_evidence", { source: "fixture" }),
    }),
  );
  assert.equal(report.session.status, "NOT_READY");
  assert.equal(report.evidenceClass, "FIXTURE_ONLY");
  assert.equal(report.aggregate.status, "UNKNOWN");
  assert.equal(report.aggregate.ready, false);
  assert.equal(report.aggregate.reasonCode, "fixture_bound_not_product");
  assert.equal(httpReadyPayload(report).status, 503);
});

test("R10-F2: current clock comes from ctx; expired frozen snapshot is UNKNOWN; GET does not resign producer times", () => {
  const snapshot = baseInput({
    nowMonoMs: 2_000,
    liveness: leaf("READY", "process_handler_ok"),
    session: leaf("READY", "session_established"),
  });
  const observed = snapshot.session.observedAtMonoMs;
  const expires = snapshot.session.expiresAtMonoMs;
  assert.equal(expires, 31_000);
  const ctx = { config: { statusHost: "127.0.0.1" }, snapshot };
  const mid = dispatch({ method: "GET", url: "/ready", headers: {} }, { ...ctx, nowMonoMs: 9_000 });
  const midBody = JSON.parse(mid.res.body);
  assert.equal(midBody.session.status, "READY");
  assert.equal(midBody.session.observedAtMonoMs, observed);
  assert.equal(midBody.session.expiresAtMonoMs, expires);
  assert.equal(midBody.reportAtMonoMs, 9_000);
  assert.notEqual(midBody.reportAtMonoMs, snapshot.nowMonoMs);

  const expired = dispatch({ method: "GET", url: "/ready", headers: {} }, { ...ctx, nowMonoMs: 31_000 });
  const expBody = JSON.parse(expired.res.body);
  assert.equal(expired.res.code, 503);
  assert.equal(expBody.session.status, "UNKNOWN");
  assert.equal(expBody.session.reasonCode, "evidence_expired");
  assert.equal(expBody.session.observedAtMonoMs, observed);
  assert.equal(expBody.session.expiresAtMonoMs, expires);
  assert.equal(expBody.reportAtMonoMs, 31_000);
  assert.equal(expBody.liveness.status, "UNKNOWN");
  assert.equal(expBody.liveness.reasonCode, "evidence_expired");
  assert.equal(expBody.liveness.observedAtMonoMs, snapshot.liveness.observedAtMonoMs);

  const again = dispatch({ method: "GET", url: "/ready", headers: {} }, { ...ctx, nowMonoMs: 40_000 });
  const againBody = JSON.parse(again.res.body);
  assert.equal(againBody.session.observedAtMonoMs, observed);
  assert.equal(againBody.session.expiresAtMonoMs, expires);
  assert.equal(againBody.reportAtMonoMs, 40_000);
  assert.equal(snapshot.session.observedAtMonoMs, observed);
  assert.equal(snapshot.session.expiresAtMonoMs, expires);
  assert.equal(snapshot.nowMonoMs, 2_000);
});

test("R10-F2: production snapshot does not stamp B/C/D from the query clock", () => {
  const first = buildInProcessSnapshot(
    {
      ownerGeneration: 1,
      role: "edge",
      mode: "fixed-port",
      heartbeatValidated: true,
      heartbeatSec: 15,
    },
    5_000,
  );
  assert.equal(first.liveness.observedAtMonoMs, 5_000);
  assert.equal(first.session.observedAtMonoMs, null);
  assert.equal(first.static.observedAtMonoMs, null);
  assert.equal(first.datapath.listeners.observedAtMonoMs, null);
  const second = buildInProcessSnapshot(
    {
      ownerGeneration: 1,
      role: "edge",
      mode: "fixed-port",
      heartbeatValidated: true,
      heartbeatSec: 15,
      producer: { session: { observedAtMonoMs: 1_000, expiresAtMonoMs: 31_000, ownerGeneration: 1, generation: 1 } },
    },
    40_000,
  );
  assert.equal(second.liveness.observedAtMonoMs, 40_000);
  assert.equal(second.session.observedAtMonoMs, 1_000);
  assert.equal(second.session.expiresAtMonoMs, 31_000);
});

test("R10-F3: missing root or leaf owner is not accepted even with valid times", () => {
  const noRoot = evaluateReadiness(
    baseInput({
      ownerGeneration: undefined,
      liveness: leaf("READY", "process_handler_ok", { ownerGeneration: 1 }),
      session: leaf("READY", "session_established", { ownerGeneration: 1 }),
    }),
  );
  assert.equal(noRoot.liveness.status, "UNKNOWN");
  assert.equal(noRoot.liveness.reasonCode, "owner_required");
  assert.notEqual(noRoot.aggregate.status, "READY");
  const noLeaf = evaluateReadiness(
    baseInput({
      ownerGeneration: 1,
      session: leaf("READY", "session_established", { ownerGeneration: undefined }),
    }),
  );
  // leaf() would still set owner 1 if we pass undefined after default; force omit
  assert.equal(noLeaf.ownerGeneration, 1);
  const stripped = { ...leaf("READY", "session_established") };
  delete stripped.ownerGeneration;
  const missingLeafOwner = evaluateReadiness(baseInput({ session: stripped }));
  assert.equal(missingLeafOwner.session.status, "UNKNOWN");
  assert.equal(missingLeafOwner.session.reasonCode, "owner_required");
  assert.notEqual(missingLeafOwner.session.status, "READY");
});

test("R10-F3: same-owner close barrier rejects late gen-1 READY; new owner rejects old records", () => {
  const producer = createMemoryProducer({
    ownerGeneration: 1,
    nowMonoMs: 1_000,
    ttlMs: 30_000,
    heartbeatValidated: true,
    heartbeatSec: 15,
  });
  producer.observe("liveness", { status: "READY", reasonCode: "process_handler_ok", generation: 1 });
  producer.observe("static", { status: "READY", reasonCode: "config_loaded", generation: 1 });
  producer.observe("listeners", { status: "READY", reasonCode: "listeners_bound", generation: 1, count: 1 });
  const readyLeaf = producer.observe("session", { status: "READY", reasonCode: "session_established", generation: 1 });
  const opened = evaluateReadiness(producer.snapshot({ reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run", ownerGeneration: 1 }) }));
  assert.equal(opened.session.status, "READY");

  producer.setNow(2_000);
  producer.close("session", { generation: 1, reasonCode: "session_closed" });
  const closed = evaluateReadiness(producer.snapshot({ reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run", ownerGeneration: 1 }) }));
  assert.equal(closed.session.status, "NOT_READY");
  assert.equal(closed.session.reasonCode, "session_closed");
  assert.equal(closed.aggregate.status, "NOT_READY");
  assert.equal(closed.barriers, undefined);

  producer.setNow(3_000);
  producer.replay("session", readyLeaf);
  const replayed = evaluateReadiness(producer.snapshot({ reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run", ownerGeneration: 1 }) }));
  assert.equal(replayed.session.generation, 1);
  assert.equal(replayed.session.observedAtMonoMs, 1_000);
  assert.equal(replayed.session.status, "UNKNOWN");
  assert.equal(replayed.session.reasonCode, "generation_retired");
  assert.notEqual(replayed.session.status, "READY");

  producer.observe("session", { status: "READY", reasonCode: "session_established", generation: 3 });
  const renewed = evaluateReadiness(producer.snapshot({ reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run", ownerGeneration: 1 }) }));
  assert.equal(renewed.session.status, "READY");
  assert.equal(renewed.session.generation, 3);

  producer.changeOwner(2);
  producer.replay("session", readyLeaf);
  const foreign = evaluateReadiness(producer.snapshot({ reachability: leaf("UNKNOWN", "NOT_RUN", { source: "not_run", ownerGeneration: 2 }) }));
  assert.equal(foreign.ownerGeneration, 2);
  assert.equal(foreign.session.status, "UNKNOWN");
  assert.equal(foreign.session.reasonCode, "cross_owner");
  assert.notEqual(foreign.session.status, "READY");
});


function snapFacts(extra = {}) {
  return {
    ownerGeneration: 1,
    role: "edge",
    mode: "fixed-port",
    platform: "linux",
    heartbeatSec: 15,
    heartbeatValidated: true,
    ...extra,
  };
}

test("R7-O1: listeners READY only when listenerCount>0; missing or zero stay UNKNOWN not READY", () => {
  const ready = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 2 }), 1_000));
  assert.equal(ready.datapath.listeners.status, "READY");
  assert.equal(ready.datapath.listeners.reasonCode, "listeners_bound");
  assert.equal(ready.datapath.listeners.count, 2);
  const missing = evaluateReadiness(buildInProcessSnapshot(snapFacts({}), 1_000));
  assert.equal(missing.datapath.listeners.status, "UNKNOWN");
  assert.equal(missing.datapath.listeners.reasonCode, "listeners_unknown");
  assert.notEqual(missing.datapath.listeners.status, "READY");
  const zero = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 0 }), 1_000));
  assert.equal(zero.datapath.listeners.status, "UNKNOWN");
  assert.equal(zero.datapath.listeners.reasonCode, "listeners_unknown");
  assert.notEqual(zero.datapath.listeners.status, "READY");
});

test("R7-O1: takeover READY only with takeoverApplied; unproven or refused are not READY", () => {
  const applied = evaluateReadiness(buildInProcessSnapshot(snapFacts({ mode: "system-forward", takeoverApplied: true }), 1_000));
  assert.equal(applied.datapath.takeover.status, "READY");
  assert.equal(applied.datapath.takeover.reasonCode, "takeover_applied");
  const unproven = evaluateReadiness(buildInProcessSnapshot(snapFacts({ mode: "system-forward" }), 1_000));
  assert.equal(unproven.datapath.takeover.status, "UNKNOWN");
  assert.equal(unproven.datapath.takeover.reasonCode, "takeover_claimed_unproven");
  assert.notEqual(unproven.datapath.takeover.status, "READY");
  const refused = evaluateReadiness(buildInProcessSnapshot(snapFacts({ mode: "system-forward", takeoverApplied: true, takeoverRefused: true }), 1_000));
  assert.equal(refused.datapath.takeover.status, "NOT_READY");
  assert.equal(refused.datapath.takeover.reasonCode, "takeover_refused");
  assert.notEqual(refused.datapath.takeover.status, "READY");
  const fixed = evaluateReadiness(buildInProcessSnapshot(snapFacts({ mode: "fixed-port", takeoverApplied: true }), 1_000));
  assert.notEqual(fixed.datapath.takeover.status, "READY");
});

test("R7-O1: dns READY only when listening and hijacked; missing evidence stays UNKNOWN not READY", () => {
  const ready = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward", platform: "linux", dnsListening: true, dnsHijacked: true,
  }), 1_000));
  assert.equal(ready.datapath.dns.status, "READY");
  assert.equal(ready.datapath.dns.reasonCode, "dns_hijacked");
  const missing = evaluateReadiness(buildInProcessSnapshot(snapFacts({ mode: "system-forward", platform: "linux" }), 1_000));
  assert.equal(missing.datapath.dns.status, "UNKNOWN");
  assert.equal(missing.datapath.dns.reasonCode, "dns_listening_unproven");
  assert.notEqual(missing.datapath.dns.status, "READY");
  const listenOnly = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward", platform: "linux", dnsListening: true, dnsHijacked: false,
  }), 1_000));
  assert.equal(listenOnly.datapath.dns.status, "NOT_READY");
  assert.equal(listenOnly.datapath.dns.reasonCode, "dns_not_hijacked");
  assert.notEqual(listenOnly.datapath.dns.status, "READY");
  const refused = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward", platform: "linux", dnsListening: true, dnsHijacked: true, takeoverRefused: true,
  }), 1_000));
  assert.equal(refused.datapath.dns.status, "NOT_READY");
  assert.equal(refused.datapath.dns.reasonCode, "dns_refused_with_takeover");
  assert.notEqual(refused.datapath.dns.status, "READY");
});

test("R7-G1: report context uses started config; hot-reload mode changes do not", () => {
  const startedSf = { role: "edge", mode: "system-forward" };
  const liveFp = { role: "edge", mode: "fixed-port" };
  assert.deepEqual(reportContextFromStartedConfig(startedSf, liveFp), { role: "edge", mode: "system-forward" });
  for (const bad of ["System-Forward", "system_forward", "", undefined]) {
    const ctx = reportContextFromStartedConfig(startedSf, { role: "gate", mode: bad });
    assert.equal(ctx.mode, "system-forward", String(bad));
    assert.equal(ctx.role, "edge", String(bad));
  }
  const startedFp = { role: "gate", mode: "fixed-port" };
  assert.deepEqual(reportContextFromStartedConfig(startedFp, { role: "edge", mode: "system-forward" }), { role: "gate", mode: "fixed-port" });
  // Agent /ready must close over startStatus config, not live.mode.
  const src = readFileSync(AGENT, "utf8");
  assert.ok(src.includes("reportContextFromStartedConfig(config, live)"));
  assert.equal(src.includes("mode: live.mode"), false);
  assert.ok(src.includes("takeoverApplied: Boolean(takeover.applied) && !takeover.refused"));
  assert.ok(src.includes('pathname === "/health"'));
  assert.ok(src.includes('pathname === "/metrics"'));
  assert.ok(src.includes("metricsAllowed(config, req, url)"));
});

test("R8-G1: interpretTakeoverScriptResult requires LEXIS-APPLIED; five fixture cases; does not run scripts", () => {
  const noRoot = interpretTakeoverScriptResult({
    stdout: "没有 root，规则留在本文件，未改系统转发\n",
  });
  assert.equal(noRoot.applied, false);
  assert.equal(noRoot.hasAppliedMarker, false);
  assert.equal(noRoot.hasRefuseMarker, false);
  assert.equal(noRoot.hasError, false);

  const noIp = interpretTakeoverScriptResult({
    stdout: "没有 ip 命令。进程仍会尝试打开 lexis0。\nLEXIS-DNS-HIJACK: nft\n",
  });
  assert.equal(noIp.applied, false);
  assert.equal(noIp.hasAppliedMarker, false);
  assert.ok(noIp.hijack && noIp.hijack.backend === "nft");

  const refused = interpretTakeoverScriptResult({
    stdout: "LEXIS-REFUSE: 没有可用的 TPROXY（nft tproxy 和 iptables TPROXY 都试过）\n",
    err: { message: "Command failed: sh apply-forward.sh" },
  });
  assert.equal(refused.applied, false);
  assert.equal(refused.hasRefuseMarker, true);
  assert.equal(refused.hasError, true);
  assert.match(refused.refuseReason, /没有可用的 TPROXY/);

  const failed = interpretTakeoverScriptResult({
    err: { message: "spawn sh ENOENT" },
    stderr: "",
  });
  assert.equal(failed.applied, false);
  assert.equal(failed.hasError, true);
  assert.equal(failed.hasAppliedMarker, false);
  assert.match(failed.refuseReason, /转发脚本失败/);

  const ok = interpretTakeoverScriptResult({
    stdout: "redirect 混合：TCP 走 nat REDIRECT\nLEXIS-DNS-HIJACK: nft v6：已劫持\nLEXIS-APPLIED\n",
  });
  assert.equal(ok.applied, true);
  assert.equal(ok.hasAppliedMarker, true);
  assert.equal(ok.hasRefuseMarker, false);
  assert.equal(ok.hasError, false);
  assert.equal(ok.hijack.backend, "nft");
  assert.equal(ok.hijack.v6, true);

  const markedButRefused = interpretTakeoverScriptResult({
    stdout: "LEXIS-REFUSE: 规则装到一半失败（exit 1），已撤掉本程序装的全部规则（含 53 劫持），整体不接管\nLEXIS-APPLIED\n",
  });
  assert.equal(markedButRefused.applied, false);
  assert.equal(markedButRefused.hasAppliedMarker, true);
  assert.equal(markedButRefused.hasRefuseMarker, true);

  const markedButErr = interpretTakeoverScriptResult({
    stdout: "LEXIS-APPLIED\n",
    err: { message: "killed" },
  });
  assert.equal(markedButErr.applied, false);
  assert.equal(markedButErr.hasError, true);

  // Source assertions: do not execute sh/ps1. Successful ends emit the marker;
  // non-root and tun-without-ip exit 0 branches must not.
  const src = readFileSync(AGENT, "utf8");
  const nonRoot = src.match(/if \[ "\$\(id -u\)" -ne 0 \]; then[\s\S]*?\nfi/);
  assert.ok(nonRoot, "non-root branch present");
  assert.equal(nonRoot[0].includes("LEXIS-APPLIED"), false);
  assert.ok(nonRoot[0].includes("exit 0"));
  const noIpBranch = src.match(/echo "没有 ip 命令。进程仍会尝试打开 lexis0。"[\s\S]*?exit 0/);
  assert.ok(noIpBranch, "no-ip branch present");
  assert.equal(noIpBranch[0].includes("LEXIS-APPLIED"), false);
  assert.ok(src.includes('echo "LEXIS-APPLIED"'));
  assert.ok(src.includes('Write-Output "LEXIS-APPLIED"'));
  assert.ok(src.includes("interpretTakeoverScriptResult"));
  assert.equal(src.includes("if (!err) takeover.applied = true"), false);
  assert.ok(src.includes("if (parsed.applied) takeover.applied = true"));
});

test("R8-G2: listenerFailedCount>0 is NOT_READY/listeners_missing even when some are bound", () => {
  const failed = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 2, listenerFailedCount: 1 }), 1_000));
  assert.equal(failed.datapath.listeners.status, "NOT_READY");
  assert.equal(failed.datapath.listeners.reasonCode, "listeners_missing");
  assert.equal(failed.datapath.listeners.count, 2);
  assert.notEqual(failed.datapath.listeners.status, "READY");

  const failedOnly = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 0, listenerFailedCount: 1 }), 1_000));
  assert.equal(failedOnly.datapath.listeners.status, "NOT_READY");
  assert.equal(failedOnly.datapath.listeners.reasonCode, "listeners_missing");

  const ok = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 1, listenerFailedCount: 0 }), 1_000));
  assert.equal(ok.datapath.listeners.status, "READY");
  assert.equal(ok.datapath.listeners.reasonCode, "listeners_bound");

  const unknown = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 0, listenerFailedCount: 0 }), 1_000));
  assert.equal(unknown.datapath.listeners.status, "UNKNOWN");
  assert.equal(unknown.datapath.listeners.reasonCode, "listeners_unknown");

  // Absent/null means no failure recorded (not an illegal value). Illegal values: see R10-P3b.
  for (const absent of [undefined, null]) {
    const report = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 2, listenerFailedCount: absent }), 1_000));
    assert.equal(report.datapath.listeners.status, "READY", String(absent));
    assert.equal(report.datapath.listeners.reasonCode, "listeners_bound", String(absent));
  }

  const src = readFileSync(AGENT, "utf8");
  assert.ok(src.includes("noteListenerFailed"));
  assert.ok(src.includes("listenerFailedCount,"));
  assert.ok(src.includes("readinessStore.snapshotFacts"));
  // events module is not modified in this slice; failed count is passed via snapshotFacts base.
});

test("R8-G3: missing or illegal started.mode stays fixed-port; live is not used", () => {
  const lives = [
    { role: "gate", mode: "system-forward" },
    { role: "edge", mode: "fixed-port" },
    { role: "gate", mode: "System-Forward" },
    { role: "edge", mode: undefined },
    { role: "gate", mode: null },
    {},
  ];
  for (const live of lives) {
    const missing = reportContextFromStartedConfig({ role: "edge" }, live);
    assert.equal(missing.mode, "fixed-port", `missing mode vs ${JSON.stringify(live)}`);
    assert.equal(missing.role, "edge");
    const nul = reportContextFromStartedConfig({ role: "edge", mode: null }, live);
    assert.equal(nul.mode, "fixed-port", `null mode vs ${JSON.stringify(live)}`);
    const illegal = reportContextFromStartedConfig({ role: "edge", mode: "System-Forward" }, live);
    assert.equal(illegal.mode, "fixed-port", `illegal mode vs ${JSON.stringify(live)}`);
    const empty = reportContextFromStartedConfig({}, live);
    assert.equal(empty.mode, "fixed-port");
    // role also does not fall back to live
    const roleMissing = reportContextFromStartedConfig({ mode: "fixed-port" }, { role: "gate", mode: "system-forward" });
    assert.equal(roleMissing.role, "edge");
    assert.equal(roleMissing.mode, "fixed-port");
  }
  const startedSf = reportContextFromStartedConfig({ role: "edge", mode: "system-forward" }, { role: "gate", mode: "fixed-port" });
  assert.deepEqual(startedSf, { role: "edge", mode: "system-forward" });
});

test("R10-P3a: applied marker only from last non-empty stdout line; no scripts run", () => {
  const ok = interpretTakeoverScriptResult({
    stdout: "redirect 混合：TCP 走 nat REDIRECT\nLEXIS-DNS-HIJACK: nft v6：已劫持\nLEXIS-APPLIED\n",
  });
  assert.equal(ok.applied, true);
  assert.equal(ok.hasAppliedMarker, true);

  const trailingBlank = interpretTakeoverScriptResult({
    stdout: "LEXIS-APPLIED\n\n",
  });
  assert.equal(trailingBlank.applied, true);

  const onlyStderr = interpretTakeoverScriptResult({
    stdout: "ok\n",
    stderr: "LEXIS-APPLIED\n",
  });
  assert.equal(onlyStderr.applied, false);
  assert.equal(onlyStderr.hasAppliedMarker, false);

  const onlyErrMsg = interpretTakeoverScriptResult({
    stdout: "",
    err: { message: "LEXIS-APPLIED" },
  });
  assert.equal(onlyErrMsg.applied, false);
  assert.equal(onlyErrMsg.hasError, true);
  assert.equal(onlyErrMsg.hasAppliedMarker, false);

  const notLast = interpretTakeoverScriptResult({
    stdout: "LEXIS-APPLIED\nstill working\n",
  });
  assert.equal(notLast.applied, false);
  assert.equal(notLast.hasAppliedMarker, false);

  const midLine = interpretTakeoverScriptResult({
    stdout: "prefix LEXIS-APPLIED\n",
  });
  assert.equal(midLine.applied, false);

  const suffix = interpretTakeoverScriptResult({
    stdout: "LEXIS-APPLIED yeah\n",
  });
  assert.equal(suffix.applied, false);

  const empty = interpretTakeoverScriptResult({ stdout: "", stderr: "" });
  assert.equal(empty.applied, false);
  const missing = interpretTakeoverScriptResult({});
  assert.equal(missing.applied, false);
});

test("R10-P3b: illegal listenerFailedCount is NOT_READY, not READY", () => {
  const ok = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 2, listenerFailedCount: 0 }), 1_000));
  assert.equal(ok.datapath.listeners.status, "READY");
  assert.equal(ok.datapath.listeners.reasonCode, "listeners_bound");

  const failed = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 2, listenerFailedCount: 3 }), 1_000));
  assert.equal(failed.datapath.listeners.status, "NOT_READY");
  assert.equal(failed.datapath.listeners.reasonCode, "listeners_missing");

  for (const bad of ["1", -1, NaN, 1.5, true, 2 ** 60]) {
    const report = evaluateReadiness(buildInProcessSnapshot(snapFacts({ listenerCount: 2, listenerFailedCount: bad }), 1_000));
    assert.equal(report.datapath.listeners.status, "NOT_READY", String(bad));
    assert.equal(report.datapath.listeners.reasonCode, "listeners_missing", String(bad));
    assert.notEqual(report.datapath.listeners.status, "READY", String(bad));
  }
});

test("R10-O2: refused or err takeover leaf is NOT_READY, not UNKNOWN", () => {
  const refused = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward",
    platform: "windows",
    takeoverRefused: true,
    takeoverApplied: false,
  }), 1_000));
  assert.equal(refused.datapath.takeover.status, "NOT_READY");
  assert.equal(refused.datapath.takeover.reasonCode, "takeover_refused");
  assert.notEqual(refused.datapath.takeover.status, "UNKNOWN");

  const unproven = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward",
    platform: "windows",
    takeoverRefused: false,
    takeoverApplied: false,
  }), 1_000));
  assert.equal(unproven.datapath.takeover.status, "UNKNOWN");
  assert.equal(unproven.datapath.takeover.reasonCode, "takeover_claimed_unproven");

  const parsedRefuse = interpretTakeoverScriptResult({
    stdout: "LEXIS-REFUSE: 需要管理员权限\n",
    err: { message: "Command failed: powershell.exe" },
  });
  assert.equal(parsedRefuse.applied, false);
  assert.equal(parsedRefuse.hasRefuseMarker, true);
  assert.equal(parsedRefuse.hasError, true);
  assert.match(parsedRefuse.refuseReason, /需要管理员权限/);
});

test("R10-G1 G2 G3 O1: source assertions only, no sh/ps1/agent main", () => {
  const src = readFileSync(AGENT, "utf8");

  // R10-G1 ps1
  assert.ok(src.includes("$ErrorActionPreference = 'Stop'"));
  assert.ok(src.includes("IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"));
  assert.ok(src.includes('Write-Output "LEXIS-REFUSE: 需要管理员权限"'));
  const windivertStart = src.indexOf("Start-Process -FilePath $exe");
  assert.ok(windivertStart > 0);
  const afterStart = src.slice(windivertStart, src.indexOf("} else {", windivertStart) > windivertStart ? src.indexOf("} else {", windivertStart) : windivertStart + 800);
  assert.equal(afterStart.includes("LEXIS-APPLIED"), false, "windivert must not emit LEXIS-APPLIED");
  // portproxy success path still has the marker
  const portproxy = src.match(/if \("\$\{winMethod\}" -eq "portproxy"\) \{[\s\S]*?\} else \{/);
  assert.ok(portproxy, "portproxy branch present");
  assert.ok(portproxy[0].includes('Write-Output "LEXIS-APPLIED"'));

  // R10-O2 windows callback
  const cb = src.match(/execFile\("powershell\.exe"[\s\S]*?log\(state\.system\);/);
  assert.ok(cb, "windows execFile callback present");
  assert.ok(cb[0].includes("parsed.hasRefuseMarker || parsed.hasError"));
  assert.ok(cb[0].includes("takeover.refused = message"));

  // R10-G2 serveTun
  const serveTun = src.match(/function serveTun\(config\) \{[\s\S]*?\n\}/);
  assert.ok(serveTun, "serveTun present");
  assert.ok(serveTun[0].includes("if (!addon?.openTun)"));
  assert.ok(serveTun[0].includes("takeover.failed.push(message)"));
  assert.equal(serveTun[0].includes("takeover.applied = true"), false);
  const openCatch = serveTun[0].match(/opened = addon\.openTun\("lexis0"\);[\s\S]*?return;/);
  assert.ok(openCatch);
  assert.ok(openCatch[0].includes("takeover.failed.push(message)"));

  // R10-G3 materials failure counts; no addListener in the catch
  const tunIn = src.match(/if \(inbound\.protocol === "tunnel"\) \{[\s\S]*?return tunnel;/);
  assert.ok(tunIn, "tunnel inbound present");
  const matCatch = tunIn[0].match(/catch \(err\) \{[\s\S]*?return null;/);
  assert.ok(matCatch);
  assert.ok(matCatch[0].includes("noteListenerFailed()"));
  assert.equal(matCatch[0].includes("addListener"), false);

  // R10-G3 / R10-O1: no error listener on the listenOuter result or the status page
  assert.equal(src.includes("tunnel.on("), false);
  const outerCall = src.match(/const tunnel = listenOuter\(\{[\s\S]*?\n    \}\);/);
  assert.ok(outerCall, "listenOuter call present");
  assert.equal(outerCall[0].includes('server.on("error"') || outerCall[0].includes("tunnel.on("), false);
  assert.equal(src.includes("状态页监听失败"), false);
  assert.equal(src.includes("状态页: ${err.message}"), false);
  const startStatus = src.match(/function startStatus\(config\) \{[\s\S]*?\n\}/);
  assert.ok(startStatus);
  assert.equal(startStatus[0].includes('server.on("error"'), false);
  assert.ok(startStatus[0].includes("R10-O1"));
});

test("R12-O1: win32 windivert with known missing transparent entry is NOT_READY, not UNKNOWN", () => {
  const known = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward",
    platform: "windows",
    takeoverNoTransparentEntry: true,
    takeoverApplied: false,
    takeoverRefused: false,
  }), 1_000));
  assert.equal(known.datapath.takeover.status, "NOT_READY");
  assert.equal(known.datapath.takeover.reasonCode, "takeover_no_transparent_entry");
  assert.notEqual(known.datapath.takeover.status, "UNKNOWN");
  assert.notEqual(known.datapath.takeover.status, "READY");

  // Even a stale applied fact must not become READY once the agent knows there is no entry.
  const notReadyOverApplied = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward",
    platform: "windows",
    takeoverNoTransparentEntry: true,
    takeoverApplied: true,
    takeoverRefused: false,
  }), 1_000));
  assert.equal(notReadyOverApplied.datapath.takeover.status, "NOT_READY");
  assert.equal(notReadyOverApplied.datapath.takeover.reasonCode, "takeover_no_transparent_entry");

  const unproven = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward",
    platform: "windows",
    takeoverNoTransparentEntry: false,
    takeoverApplied: false,
    takeoverRefused: false,
  }), 1_000));
  assert.equal(unproven.datapath.takeover.status, "UNKNOWN");
  assert.equal(unproven.datapath.takeover.reasonCode, "takeover_claimed_unproven");

  const refusedFirst = evaluateReadiness(buildInProcessSnapshot(snapFacts({
    mode: "system-forward",
    platform: "windows",
    takeoverNoTransparentEntry: true,
    takeoverRefused: true,
    takeoverApplied: false,
  }), 1_000));
  assert.equal(refusedFirst.datapath.takeover.status, "NOT_READY");
  assert.equal(refusedFirst.datapath.takeover.reasonCode, "takeover_refused");

  const src = readFileSync(AGENT, "utf8");
  const wd = src.match(/config\.windows\?\.method === "windivert"\) \{[\s\S]*?return;\n  \}/);
  assert.ok(wd, "windivert serveTransparent branch present");
  assert.ok(wd[0].includes("takeover.noTransparentEntry = true"));
  assert.equal(wd[0].includes("takeover.refused"), false);
  assert.equal(wd[0].includes("refuseTakeover"), false);
  assert.ok(src.includes("takeoverNoTransparentEntry: Boolean(takeover.noTransparentEntry) && !takeover.refused"));
});

test("R12-P3a: LEXIS-DNS-HIJACK is recognized from stdout only; stderr does not count", () => {
  const fromStdout = interpretTakeoverScriptResult({
    stdout: "LEXIS-DNS-HIJACK: nft v6：已劫持\nLEXIS-APPLIED\n",
  });
  assert.ok(fromStdout.hijack);
  assert.equal(fromStdout.hijack.backend, "nft");
  assert.equal(fromStdout.hijack.v6, true);
  assert.equal(fromStdout.applied, true);

  const onlyStderr = interpretTakeoverScriptResult({
    stdout: "ok\nLEXIS-APPLIED\n",
    stderr: "LEXIS-DNS-HIJACK: nft v6：已劫持\n",
  });
  assert.equal(onlyStderr.hijack, null);
  assert.equal(onlyStderr.applied, true);

  const onlyErr = interpretTakeoverScriptResult({
    stdout: "LEXIS-APPLIED\n",
    err: { message: "LEXIS-DNS-HIJACK: xt v6" },
  });
  assert.equal(onlyErr.hijack, null);
  assert.equal(onlyErr.applied, false);
  assert.equal(onlyErr.hasError, true);
});

test("R13-P3a: expired takeover_no_transparent_entry stays NOT_READY, not evidence_expired", () => {
  const expired = evaluateReadiness(baseInput({
    nowMonoMs: 31_000,
    mode: "system-forward",
    platform: "windows",
    datapath: {
      listeners: leaf("READY", "listeners_bound", { count: 1 }),
      takeover: leaf("NOT_READY", "takeover_no_transparent_entry"),
      dns: leaf("UNKNOWN", "dns_not_in_mode"),
    },
  }));
  assert.equal(expired.datapath.takeover.status, "NOT_READY");
  assert.equal(expired.datapath.takeover.reasonCode, "takeover_no_transparent_entry");
  assert.notEqual(expired.datapath.takeover.reasonCode, "evidence_expired");
  assert.notEqual(expired.datapath.takeover.status, "UNKNOWN");
});
