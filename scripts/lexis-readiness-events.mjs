/**
 * PR-010 production event store (r5: owner rebuild, bounded ring, session tokens).
 * Wires existing session / listener / takeover events into the memory producer
 * and same-owner generation watermark. Counts are attributable to event ids.
 * Event records never store raw peer keys, endpoints, tokens, or host:port.
 */
import { createMemoryProducer, isSafeNonNegInt } from "./lexis-readiness.mjs";

export const EVENT_LOG_LIMIT = 4096;

function isRole(value) {
  return value === "edge" || value === "gate";
}

/** Untokened (legacy) records may be closed without a token. Tokened records require the same token. */
function tokensAgree(stored, given) {
  if (stored === undefined) return true;
  return stored === given;
}

/**
 * @param {{ ownerGeneration?: number|null, nowMonoMs?: number, heartbeatSec?: unknown, heartbeatValidated?: boolean, ttlMs?: number, role?: string, mode?: string, platform?: string, clock?: () => number }} [opts]
 */
export function createProductionReadinessStore(opts = {}) {
  const clock = typeof opts.clock === "function" ? opts.clock : null;
  const producer = createMemoryProducer(opts);
  let role = isRole(opts.role) ? opts.role : "edge";
  const events = [];
  const liveEvents = new Map();
  let nextEventId = 1;
  let nextRefId = 1;
  const rawToRef = new Map();
  const outboundPending = new Map();
  const outboundEstablished = new Map();
  const inboundEstablished = new Map();
  const liveListenerEvents = [];
  let requiredRefs = [];
  let requiredDefined = false;
  let takeoverRefused = false;
  let lastStatic = null;
  let lastSessionStatus = null;

  function tick() {
    if (clock) {
      const n = clock();
      if (isSafeNonNegInt(n)) producer.setNow(n);
    }
    return producer.now();
  }

  function refOf(raw) {
    const key = raw == null ? "" : String(raw);
    if (!key) return null;
    if (!rawToRef.has(key)) rawToRef.set(key, `p${nextRefId++}`);
    return rawToRef.get(key);
  }

  function emit(kind, rec = {}) {
    const ev = {
      eventId: nextEventId++,
      kind,
      atMonoMs: tick(),
      ownerGeneration: producer.owner(),
    };
    if (isSafeNonNegInt(rec.generation)) ev.generation = rec.generation;
    if (typeof rec.ref === "string" && rec.ref) ev.ref = rec.ref;
    if (isSafeNonNegInt(rec.count)) ev.count = rec.count;
    const frozen = Object.freeze({ ...ev });
    events.push(frozen);
    while (events.length > EVENT_LOG_LIMIT) events.shift();
    return frozen;
  }

  function rememberLive(ev) {
    if (ev && isSafeNonNegInt(ev.eventId)) liveEvents.set(ev.eventId, ev);
  }

  function forgetLive(eventId) {
    if (isSafeNonNegInt(eventId)) liveEvents.delete(eventId);
  }

  function requiredFlags() {
    if (!requiredDefined || requiredRefs.length === 0) {
      return {
        requiredPeersDefined: false,
        requiredPeersAllEstablished: false,
        requiredPeersAnyMissing: false,
      };
    }
    const present = (ref) => outboundEstablished.has(ref) || inboundEstablished.has(ref);
    return {
      requiredPeersDefined: true,
      requiredPeersAllEstablished: requiredRefs.every(present),
      requiredPeersAnyMissing: requiredRefs.some((ref) => !present(ref)),
    };
  }

  function syncSessionAggregate() {
    const flags = requiredFlags();
    const inbound = inboundEstablished.size;
    const outbound = outboundEstablished.size;
    const shouldReady =
      flags.requiredPeersDefined &&
      flags.requiredPeersAllEstablished &&
      (role === "edge" ? outbound > 0 : inbound > 0);
    const shouldClose = flags.requiredPeersDefined && flags.requiredPeersAnyMissing && lastSessionStatus === "READY";

    if (shouldReady && lastSessionStatus !== "READY") {
      const generation = lastSessionStatus == null ? 1 : (producer.snapshot().session?.generation || 0) + 1;
      producer.observe("session", {
        status: "READY",
        reasonCode: "session_established",
        generation,
        inboundEstablishedCount: inbound,
        outboundEstablishedCount: outbound,
        outboundPendingCount: outboundPending.size,
      });
      emit("session_aggregate_ready", { generation });
      lastSessionStatus = "READY";
      return;
    }
    if (shouldClose) {
      const closed = producer.close("session", { reasonCode: "session_disconnected" });
      emit("session_aggregate_closed", { generation: closed.generation });
      lastSessionStatus = "NOT_READY";
    }
  }

  function producerLeaves() {
    const snap = producer.snapshot();
    return {
      static: snap.static,
      session: snap.session,
      listeners: snap.datapath?.listeners,
      takeover: snap.datapath?.takeover,
      dns: snap.datapath?.dns,
    };
  }

  function lookupEvent(eventId) {
    if (!isSafeNonNegInt(eventId)) return null;
    const live = liveEvents.get(eventId);
    if (live) return { ...live };
    const ev = events.find((item) => item.eventId === eventId);
    return ev ? { ...ev } : null;
  }

  const api = {
    setNow(ms) {
      return producer.setNow(ms);
    },
    now() {
      return producer.now();
    },
    owner() {
      return producer.owner();
    },
    setHeartbeat(sec, validated) {
      return producer.setHeartbeat(sec, validated);
    },
    setRole(next) {
      if (isRole(next)) role = next;
      syncSessionAggregate();
      return role;
    },
    changeOwner(nextOwner) {
      const snap = {
        pending: [...outboundPending.entries()].map(([ref, rec]) => [ref, { ...rec }]),
        established: [...outboundEstablished.entries()].map(([ref, rec]) => [ref, { ...rec }]),
        inbound: [...inboundEstablished.entries()].map(([ref, rec]) => [ref, { ...rec }]),
        listenerCount: liveListenerEvents.length,
        takeoverRefused,
        lastStatic,
      };
      const owner = producer.changeOwner(nextOwner);
      producer.clearLeaves();
      outboundPending.clear();
      outboundEstablished.clear();
      inboundEstablished.clear();
      liveListenerEvents.length = 0;
      liveEvents.clear();
      takeoverRefused = false;
      lastSessionStatus = null;
      emit("owner_changed");

      for (const [ref, rec] of snap.pending) {
        const ev = emit("outbound_pending", { ref });
        outboundPending.set(ref, { eventId: ev.eventId, ref, token: rec.token });
        rememberLive(ev);
      }
      for (const [ref, rec] of snap.established) {
        outboundPending.delete(ref);
        const ev = emit("outbound_established", { ref });
        outboundEstablished.set(ref, { eventId: ev.eventId, ref, token: rec.token });
        rememberLive(ev);
      }
      for (const [ref, rec] of snap.inbound) {
        const ev = emit("inbound_established", { ref });
        inboundEstablished.set(ref, { eventId: ev.eventId, ref, token: rec.token });
        rememberLive(ev);
      }
      for (let i = 0; i < snap.listenerCount; i += 1) {
        api.listenerBound();
      }
      syncSessionAggregate();
      if (snap.takeoverRefused) api.noteTakeoverRefused();
      if (snap.lastStatic?.status === "NOT_READY") api.noteStaticFailed(snap.lastStatic.reasonCode);
      else if (snap.lastStatic) api.observeStatic(snap.lastStatic);
      return owner;
    },
    setRequiredPeers(rawKeys) {
      if (!Array.isArray(rawKeys) || rawKeys.length === 0) {
        requiredRefs = [];
        requiredDefined = false;
        emit("required_peers_set", { count: 0 });
        syncSessionAggregate();
        return { requiredPeersDefined: false, refs: [] };
      }
      const refs = [];
      for (const raw of rawKeys) {
        const ref = refOf(raw);
        if (ref && !refs.includes(ref)) refs.push(ref);
      }
      requiredRefs = refs;
      requiredDefined = refs.length > 0;
      emit("required_peers_set", { count: refs.length });
      syncSessionAggregate();
      return { requiredPeersDefined: requiredDefined, refs: [...refs] };
    },
    outboundPending(rawKey, token) {
      const ref = refOf(rawKey);
      if (!ref) return null;
      const est = outboundEstablished.get(ref);
      if (est && est.token === token) return null;
      const pending = outboundPending.get(ref);
      if (pending && pending.token === token) return pending;
      const ev = emit("outbound_pending", { ref });
      if (pending) forgetLive(pending.eventId);
      outboundPending.set(ref, { eventId: ev.eventId, ref, token });
      rememberLive(ev);
      syncSessionAggregate();
      return ev;
    },
    outboundEstablished(rawKey, token) {
      const ref = refOf(rawKey);
      if (!ref) return null;
      const pending = outboundPending.get(ref);
      if (pending && tokensAgree(pending.token, token)) {
        outboundPending.delete(ref);
        forgetLive(pending.eventId);
      }
      const cur = outboundEstablished.get(ref);
      if (cur && cur.token === token) return cur;
      if (cur && cur.token === undefined && token === undefined) return cur;
      if (cur) forgetLive(cur.eventId);
      const ev = emit("outbound_established", { ref });
      outboundEstablished.set(ref, { eventId: ev.eventId, ref, token });
      rememberLive(ev);
      syncSessionAggregate();
      return ev;
    },
    outboundClosed(rawKey, token) {
      const ref = refOf(rawKey);
      if (!ref) return null;
      let ev = null;
      const pending = outboundPending.get(ref);
      if (pending && tokensAgree(pending.token, token)) {
        outboundPending.delete(ref);
        forgetLive(pending.eventId);
        ev = emit("outbound_failed", { ref });
      }
      const est = outboundEstablished.get(ref);
      if (est && tokensAgree(est.token, token)) {
        outboundEstablished.delete(ref);
        forgetLive(est.eventId);
        ev = emit("outbound_closed", { ref });
        syncSessionAggregate();
        return ev;
      }
      if (ev) {
        syncSessionAggregate();
        return ev;
      }
      return null;
    },
    inboundEstablished(rawKey, token) {
      const ref = refOf(rawKey);
      if (!ref) return null;
      const cur = inboundEstablished.get(ref);
      if (cur && (token === undefined || cur.token === undefined || cur.token === token)) {
        if (cur.token === token || (cur.token === undefined && token === undefined)) return cur;
      }
      if (cur) forgetLive(cur.eventId);
      const ev = emit("inbound_established", { ref });
      inboundEstablished.set(ref, { eventId: ev.eventId, ref, token });
      rememberLive(ev);
      syncSessionAggregate();
      return ev;
    },
    inboundClosed(rawKey, token) {
      const ref = refOf(rawKey);
      if (!ref) return null;
      const cur = inboundEstablished.get(ref);
      if (!cur || !tokensAgree(cur.token, token)) return null;
      inboundEstablished.delete(ref);
      forgetLive(cur.eventId);
      const ev = emit("inbound_closed", { ref });
      syncSessionAggregate();
      return ev;
    },
    listenerBound() {
      const ev = emit("listener_bound", { count: liveListenerEvents.length + 1 });
      liveListenerEvents.push(ev.eventId);
      rememberLive(ev);
      producer.observe("listeners", {
        status: "UNKNOWN",
        reasonCode: "listeners_unknown",
        generation: liveListenerEvents.length,
        count: liveListenerEvents.length,
      });
      return ev;
    },
    listenerUnbound(n = 1) {
      const drop = isSafeNonNegInt(n) ? Math.min(n, liveListenerEvents.length) : 0;
      if (drop === 0) return null;
      for (let i = 0; i < drop; i += 1) forgetLive(liveListenerEvents.pop());
      const ev = emit("listener_unbound", { count: liveListenerEvents.length });
      producer.observe("listeners", {
        status: "UNKNOWN",
        reasonCode: "listeners_unknown",
        generation: liveListenerEvents.length,
        count: liveListenerEvents.length,
      });
      return ev;
    },
    noteTakeoverRefused() {
      takeoverRefused = true;
      const closed = producer.close("takeover", { reasonCode: "takeover_refused" });
      return emit("takeover_refused", { generation: closed.generation });
    },
    observeStatic(rec = {}) {
      const inconclusive = rec.status === "UNKNOWN" || rec.reasonCode === "static_evidence_missing";
      const ready = rec.ok === true || rec.status === "READY" || rec.reasonCode === "config_loaded";
      if (!inconclusive && !ready) return api.noteStaticFailed(rec.reasonCode);
      const status = inconclusive ? "UNKNOWN" : "READY";
      const reason = status === "READY" ? "config_loaded" : "static_evidence_missing";
      const prev = producer.snapshot().static;
      const generation = isSafeNonNegInt(prev?.generation) ? prev.generation + 1 : 1;
      lastStatic = { status, reasonCode: reason };
      const leaf = producer.observe("static", { status, reasonCode: reason, generation });
      emit(status === "READY" ? "static_loaded" : "static_inconclusive", { generation: leaf.generation });
      return leaf;
    },
    noteStaticFailed(reasonCode) {
      if (reasonCode === "static_evidence_missing") {
        return api.observeStatic({ status: "UNKNOWN", reasonCode: "static_evidence_missing" });
      }
      const code = ["role_missing", "config_version_invalid", "config_token_insufficient", "config_reload_failed"].includes(reasonCode)
        ? reasonCode
        : "config_reload_failed";
      lastStatic = { status: "NOT_READY", reasonCode: code };
      const closed = producer.close("static", { reasonCode: code });
      emit("static_failed", { generation: closed.generation });
      return closed;
    },
    events() {
      return events.map((ev) => ({ ...ev }));
    },
    lookupEvent,
    eventLogLimit() {
      return EVENT_LOG_LIMIT;
    },
    countSources() {
      const ids = (map) => [...map.values()].map((rec) => rec.eventId);
      return {
        outboundEstablishedCount: { value: outboundEstablished.size, eventIds: ids(outboundEstablished) },
        outboundPendingCount: { value: outboundPending.size, eventIds: ids(outboundPending) },
        inboundEstablishedCount: { value: inboundEstablished.size, eventIds: ids(inboundEstablished) },
        listenerCount: { value: liveListenerEvents.length, eventIds: [...liveListenerEvents] },
      };
    },
    barriers() {
      return producer.barriers();
    },
    replay(kind, leaf) {
      return producer.replay(kind, leaf);
    },
    snapshotFacts(base = {}) {
      // Read-only: do not observe, close, or re-sign times on GET.
      const flags = requiredFlags();
      const leaves = producerLeaves();
      return {
        role,
        mode: base.mode,
        platform: base.platform,
        heartbeatSec: base.heartbeatSec,
        heartbeatValidated: base.heartbeatValidated,
        observedAtWall: base.observedAtWall,
        configGeneration: base.configGeneration,
        dnsListening: base.dnsListening === true,
        dnsHijacked: base.dnsHijacked === true,
        ...base,
        ownerGeneration: producer.owner(),
        takeoverRefused: takeoverRefused || base.takeoverRefused === true,
        inboundEstablishedCount: inboundEstablished.size,
        outboundEstablishedCount: outboundEstablished.size,
        outboundPendingCount: outboundPending.size,
        listenerCount: liveListenerEvents.length,
        requiredPeersDefined: flags.requiredPeersDefined,
        requiredPeersAllEstablished: flags.requiredPeersAllEstablished,
        requiredPeersAnyMissing: flags.requiredPeersAnyMissing,
        producer: leaves,
        barriers: producer.barriers(),
      };
    },
  };

  return api;
}
