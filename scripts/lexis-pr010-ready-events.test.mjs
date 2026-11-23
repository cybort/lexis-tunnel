/**
 * PR-010 r4 production producer-wiring tests.
 * In-memory / host synthetic only. No real server, bind, connect, DNS, takeover, or secret reads.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { buildInProcessSnapshot, evaluateReadiness, httpReadyPayload } from "./lexis-readiness.mjs";
import { createProductionReadinessStore, EVENT_LOG_LIMIT } from "./lexis-readiness-events.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const AGENT = resolve(HERE, "../public/agent/lexis-agent.mjs");

function clockBox(start = 1_000) {
  const box = { now: start };
  return {
    box,
    clock: () => box.now,
    advance(ms) {
      box.now += ms;
      return box.now;
    },
  };
}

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

test("r4: pending outbound is not established and each count points at source events", () => {
  const { store, box } = storeAt(1_000);
  store.setRequiredPeers(["peer-a", "peer-b"]);
  store.outboundPending("peer-a");
  store.outboundPending("peer-b");
  const sources1 = store.countSources();
  assert.equal(sources1.outboundPendingCount.value, 2);
  assert.equal(sources1.outboundEstablishedCount.value, 0);
  assert.equal(sources1.outboundPendingCount.eventIds.length, 2);
  const pendingEvents = store.events().filter((e) => e.kind === "outbound_pending");
  assert.deepEqual(sources1.outboundPendingCount.eventIds, pendingEvents.map((e) => e.eventId));
  const { snapshot } = reportOf(store, box.now);
  assert.equal(snapshot.session.outboundPendingCount, 2);
  assert.equal(snapshot.session.outboundEstablishedCount, 0);
  assert.equal(snapshot.session.status, "NOT_READY");
  assert.equal(snapshot.session.reasonCode, "session_disconnected");

  store.outboundEstablished("peer-a");
  const sources2 = store.countSources();
  assert.equal(sources2.outboundPendingCount.value, 1);
  assert.equal(sources2.outboundEstablishedCount.value, 1);
  const est = store.events().find((e) => e.kind === "outbound_established");
  assert.deepEqual(sources2.outboundEstablishedCount.eventIds, [est.eventId]);
  const stillPending = store.events().filter((e) => e.kind === "outbound_pending" && e.ref === sources2.outboundPendingCount.eventIds ? true : true);
  const pendingId = sources2.outboundPendingCount.eventIds[0];
  assert.ok(store.events().some((e) => e.eventId === pendingId && e.kind === "outbound_pending"));
});

test("r4: all required established stamps producer times; GET does not renew them", () => {
  const { store, box } = storeAt(1_000);
  store.setRequiredPeers(["peer-a"]);
  store.outboundPending("peer-a");
  store.outboundEstablished("peer-a");
  const first = reportOf(store, box.now);
  assert.equal(first.snapshot.session.status, "READY");
  assert.equal(first.snapshot.session.reasonCode, "session_established");
  assert.equal(first.snapshot.session.observedAtMonoMs, 1_000);
  assert.equal(first.snapshot.session.expiresAtMonoMs, 31_000);
  assert.equal(first.snapshot.reachability.status, "UNKNOWN");
  assert.equal(first.snapshot.reachability.reasonCode, "NOT_RUN");
  const payload = httpReadyPayload(first.report);
  assert.equal(payload.status, 503);
  assert.equal(payload.body.aggregate.ready, false);
  assert.equal(first.report.aggregate.ready, false);

  box.now = 5_000;
  const second = reportOf(store, box.now);
  assert.equal(second.snapshot.session.observedAtMonoMs, 1_000);
  assert.equal(second.snapshot.session.expiresAtMonoMs, 31_000);
  assert.equal(second.snapshot.nowMonoMs, 5_000);
  assert.equal(second.snapshot.liveness.observedAtMonoMs, 5_000);
  assert.equal(second.snapshot.static.observedAtMonoMs, null);
  assert.equal(second.snapshot.static.expiresAtMonoMs, null);
});

test("r4: close after ready retires old evidence (generation_retired)", () => {
  const { store, box } = storeAt(1_000);
  store.setRequiredPeers(["peer-a"]);
  store.outboundEstablished("peer-a");
  const first = reportOf(store, box.now);
  assert.equal(first.snapshot.session.status, "READY");
  const oldSession = { ...first.snapshot.session };

  box.now = 2_000;
  store.outboundClosed("peer-a");
  const after = reportOf(store, box.now);
  assert.equal(after.snapshot.session.status, "NOT_READY");
  assert.equal(after.snapshot.session.reasonCode, "session_disconnected");
  assert.equal(after.snapshot.session.observedAtMonoMs, 2_000);
  assert.ok(after.facts.barriers.session);
  assert.ok(after.facts.barriers.session.retiredThroughGeneration >= oldSession.generation);

  const replayed = evaluateReadiness({
    ...after.snapshot,
    session: oldSession,
    barriers: after.facts.barriers,
    nowMonoMs: box.now,
  });
  // Sealed applyLeaf: a retired READY claim is not accepted (UNKNOWN + generation_retired), not rewritten as a fresh failure.
  assert.equal(replayed.session.status, "UNKNOWN");
  assert.equal(replayed.session.reasonCode, "generation_retired");
  assert.equal(replayed.aggregate.ready, false);
  const payload = httpReadyPayload(replayed);
  assert.equal(payload.status, 503);
});

test("r4: owner change rejects old evidence (cross_owner)", () => {
  const { store, box } = storeAt(1_000);
  store.setRequiredPeers(["peer-a"]);
  store.outboundEstablished("peer-a");
  const first = reportOf(store, box.now);
  const oldSession = { ...first.snapshot.session };
  assert.equal(oldSession.ownerGeneration, 1);

  box.now = 2_000;
  store.changeOwner(2);
  store.setRequiredPeers(["peer-a"]);
  const after = reportOf(store, box.now);
  assert.equal(after.snapshot.ownerGeneration, 2);
  // r5 F1: live outbound is rebuilt under the new owner, not dropped.
  assert.equal(after.snapshot.session.outboundEstablishedCount, 1);
  assert.equal(after.snapshot.session.status, "READY");
  assert.equal(after.snapshot.session.ownerGeneration, 2);
  // New owner starts its own generation sequence (barriers were cleared); identity of the live leaf is the new owner, not a bumped number.
  assert.equal(typeof after.snapshot.session.generation, "number");
  assert.notEqual(after.snapshot.session.ownerGeneration, oldSession.ownerGeneration);
  const replayed = evaluateReadiness({
    ...after.snapshot,
    session: oldSession,
    barriers: after.facts.barriers,
    nowMonoMs: box.now,
  });
  assert.equal(replayed.session.status, "UNKNOWN");
  assert.equal(replayed.session.reasonCode, "cross_owner");
  assert.equal(replayed.aggregate.ready, false);
});

test("r4: missing owner is owner_required and does not invent owner 0", () => {
  const store = createProductionReadinessStore({
    ownerGeneration: null,
    nowMonoMs: 1_000,
    heartbeatSec: 15,
    heartbeatValidated: true,
    role: "edge",
  });
  store.setRequiredPeers(["peer-a"]);
  store.outboundEstablished("peer-a");
  const { snapshot, report } = reportOf(store, 1_000);
  assert.equal(snapshot.ownerGeneration, null);
  assert.equal(report.ownerGeneration, null);
  assert.equal(report.session.reasonCode, "owner_required");
  assert.notEqual(report.ownerGeneration, 0);
  assert.equal(report.aggregate.ready, false);
});

test("r4: gate inbound 0 is session_never_started with empty producer times", () => {
  const { store, box } = storeAt(1_000, { role: "gate" });
  const { snapshot } = reportOf(store, box.now, { role: "gate" });
  assert.equal(snapshot.session.status, "NOT_READY");
  assert.equal(snapshot.session.reasonCode, "session_never_started");
  assert.equal(snapshot.session.observedAtMonoMs, null);
  assert.equal(snapshot.session.expiresAtMonoMs, null);
});

test("r4: takeover refused stamps NOT_READY; listener counts stay attributable; E stays UNKNOWN", () => {
  const { store, box } = storeAt(1_000, { mode: "system-forward", platform: "linux" });
  store.listenerBound();
  store.listenerBound();
  const sources = store.countSources();
  assert.equal(sources.listenerCount.value, 2);
  assert.equal(sources.listenerCount.eventIds.length, 2);
  store.listenerUnbound(1);
  assert.equal(store.countSources().listenerCount.value, 1);
  store.noteTakeoverRefused();
  const { snapshot, report } = reportOf(store, box.now, { mode: "system-forward", platform: "linux" });
  assert.equal(snapshot.datapath.takeover.status, "NOT_READY");
  assert.equal(snapshot.datapath.takeover.reasonCode, "takeover_refused");
  assert.ok(snapshot.datapath.takeover.observedAtMonoMs != null);
  assert.equal(snapshot.datapath.listeners.count, 1);
  // R7-O1: a live listener_bound fact is provable READY. Count remains attributable.
  // Takeover refused and E UNKNOWN assertions below are unchanged.
  assert.equal(snapshot.datapath.listeners.status, "READY");
  assert.equal(snapshot.datapath.listeners.reasonCode, "listeners_bound");
  assert.equal(snapshot.reachability.status, "UNKNOWN");
  assert.equal(snapshot.reachability.reasonCode, "NOT_RUN");
  assert.equal(report.datapath.takeover.status, "NOT_READY");
  assert.equal(report.datapath.takeover.reasonCode, "takeover_refused");
  assert.equal(report.aggregate.ready, false);
  assert.equal(httpReadyPayload(report).status, 503);
});

test("r4: event log has only opaque refs; raw keys never appear", () => {
  const { store } = storeAt(1_000);
  store.setRequiredPeers(["secret-peer-publicRawB64", "other:443"]);
  store.outboundPending("secret-peer-publicRawB64");
  store.outboundEstablished("secret-peer-publicRawB64");
  const dumped = JSON.stringify({ events: store.events(), sources: store.countSources(), facts: store.snapshotFacts({}) });
  assert.equal(dumped.includes("secret-peer-publicRawB64"), false);
  assert.equal(dumped.includes("other:443"), false);
  assert.ok(store.events().some((e) => e.ref && /^p\d+$/.test(e.ref)));
});

test("r4: agent source wires store hooks without changing auth/health/metrics markers", () => {
  const src = readFileSync(AGENT, "utf8");
  for (const needle of [
    "createProductionReadinessStore",
    "readinessStore.outboundPending",
    "readinessStore.outboundEstablished",
    "readinessStore.outboundClosed",
    "readinessStore.inboundEstablished",
    "readinessStore.inboundClosed",
    "readinessStore.changeOwner",
    "readinessStore.setRequiredPeers",
    "readinessStore.snapshotFacts",
    "readinessStore.noteTakeoverRefused",
    "addListener(",
  ]) {
    assert.ok(src.includes(needle), `missing hook ${needle}`);
  }
  assert.ok(src.includes('pathname === "/health"'));
  assert.ok(src.includes('pathname === "/metrics"'));
  assert.ok(src.includes("metricsAllowed(config, req, url)"));
  assert.equal(src.includes("requiredPeersDefined: false"), false);
  assert.equal(src.includes("outboundEstablishedCount: 0"), false);
  assert.equal(src.includes("outboundPendingCount: 0"), false);
});

test("r5 F1: refuse takeover then change owner stays NOT_READY/takeover_refused", () => {
  const { store, box } = storeAt(1_000, { mode: "system-forward", platform: "linux" });
  store.noteTakeoverRefused();
  const first = reportOf(store, box.now, { mode: "system-forward", platform: "linux" });
  assert.equal(first.snapshot.datapath.takeover.status, "NOT_READY");
  assert.equal(first.snapshot.datapath.takeover.reasonCode, "takeover_refused");
  assert.equal(first.report.datapath.takeover.status, "NOT_READY");
  assert.equal(first.report.datapath.takeover.reasonCode, "takeover_refused");
  const oldLeaf = { ...first.snapshot.datapath.takeover };

  box.now = 2_000;
  store.changeOwner(2);
  const after = reportOf(store, box.now, { mode: "system-forward", platform: "linux" });
  assert.equal(after.snapshot.datapath.takeover.status, "NOT_READY");
  assert.equal(after.snapshot.datapath.takeover.reasonCode, "takeover_refused");
  assert.equal(after.snapshot.datapath.takeover.ownerGeneration, 2);
  assert.equal(after.report.datapath.takeover.status, "NOT_READY");
  assert.equal(after.report.datapath.takeover.reasonCode, "takeover_refused");
  assert.notEqual(after.report.datapath.takeover.reasonCode, "cross_owner");

  const spliced = evaluateReadiness({
    ...after.snapshot,
    datapath: { ...after.snapshot.datapath, takeover: oldLeaf },
    barriers: after.facts.barriers,
    nowMonoMs: box.now,
  });
  assert.equal(spliced.datapath.takeover.reasonCode, "cross_owner");
  assert.equal(spliced.datapath.takeover.status, "UNKNOWN");
});

test("r5 F1: outbound established before owner change keeps count under new generation", () => {
  const { store, box } = storeAt(1_000);
  const tok = { id: "live" };
  store.setRequiredPeers(["peer-a"]);
  store.outboundEstablished("peer-a", tok);
  const first = reportOf(store, box.now);
  assert.equal(first.snapshot.session.outboundEstablishedCount, 1);
  assert.equal(first.snapshot.session.status, "READY");
  const oldGen = first.snapshot.session.generation;
  const oldObserved = first.snapshot.session.observedAtMonoMs;

  box.now = 2_000;
  store.changeOwner(2);
  const after = reportOf(store, box.now);
  assert.equal(after.snapshot.ownerGeneration, 2);
  assert.equal(after.snapshot.session.outboundEstablishedCount, 1);
  assert.equal(after.snapshot.session.status, "READY");
  assert.equal(after.snapshot.session.reasonCode, "session_established");
  assert.equal(after.snapshot.session.ownerGeneration, 2);
  assert.equal(typeof after.snapshot.session.generation, "number");
  assert.equal(after.snapshot.session.observedAtMonoMs, 2_000);
  assert.notEqual(after.snapshot.session.observedAtMonoMs, oldObserved);
  const sources = store.countSources();
  assert.equal(sources.outboundEstablishedCount.value, 1);
  const ev = store.lookupEvent(sources.outboundEstablishedCount.eventIds[0]);
  assert.equal(ev.kind, "outbound_established");
  assert.equal(ev.ownerGeneration, 2);
  assert.equal(after.report.session.status, "READY");
  assert.notEqual(after.report.session.reasonCode, "cross_owner");
});

test("r5 F2: 100k reconnect cycles keep the event log bounded and live sources lookup-able", () => {
  const { store } = storeAt(1_000);
  store.setRequiredPeers(["peer-a"]);
  for (let i = 0; i < 100_000; i += 1) {
    const tok = { i };
    store.outboundPending("peer-a", tok);
    store.outboundEstablished("peer-a", tok);
    store.outboundClosed("peer-a", tok);
  }
  const live = { id: "still-up" };
  store.outboundPending("peer-a", live);
  store.outboundEstablished("peer-a", live);
  const ring = store.events();
  assert.ok(ring.length <= EVENT_LOG_LIMIT);
  assert.equal(EVENT_LOG_LIMIT, 4096);
  assert.ok(ring.length <= 4096);
  const sources = store.countSources();
  assert.equal(sources.outboundEstablishedCount.value, 1);
  const id = sources.outboundEstablishedCount.eventIds[0];
  const ev = store.lookupEvent(id);
  assert.ok(ev);
  assert.equal(ev.eventId, id);
  assert.equal(ev.kind, "outbound_established");
  const closedIds = ring.filter((e) => e.kind === "outbound_closed").map((e) => e.eventId);
  if (closedIds.length) assert.ok(Math.max(...closedIds) - Math.min(...closedIds) < 200_000);
});

test("r5 F3: old session close after new session establish does not drop the new count", () => {
  const { store, box } = storeAt(1_000);
  const oldJob = { id: "old" };
  const newJob = { id: "new" };
  store.setRequiredPeers(["peer-a"]);
  store.outboundPending("peer-a", oldJob);
  store.outboundEstablished("peer-a", oldJob);
  assert.equal(store.countSources().outboundEstablishedCount.value, 1);

  store.outboundPending("peer-a", newJob);
  store.outboundEstablished("peer-a", newJob);
  assert.equal(store.countSources().outboundEstablishedCount.value, 1);
  const afterReplace = reportOf(store, box.now);
  assert.equal(afterReplace.snapshot.session.status, "READY");
  assert.equal(afterReplace.snapshot.session.outboundEstablishedCount, 1);

  const closed = store.outboundClosed("peer-a", oldJob);
  assert.equal(closed, null);
  assert.equal(store.countSources().outboundEstablishedCount.value, 1);
  const afterOldClose = reportOf(store, box.now);
  assert.equal(afterOldClose.snapshot.session.status, "READY");
  assert.equal(afterOldClose.snapshot.session.outboundEstablishedCount, 1);
  const ev = store.lookupEvent(store.countSources().outboundEstablishedCount.eventIds[0]);
  assert.equal(ev.kind, "outbound_established");
});
