/**
 * PR-006 r2 shared UDP flow table (not the historical 3B 9a90 module).
 * One process budget (udpMax, default 64) covers live slots plus retired
 * generations with an unsettled open() or inflight write(). Removing a Map
 * entry does not release that reservation. Eviction is legal-activity LRU,
 * not admission FIFO. Queue TTL is swept by a table-owned timer even when
 * no further packets arrive. Each queued or inflight item settles once.
 * Keys are entry + owner + epoch + canonical tuple; closeOwned is conditional.
 */

export const UDP_LIMIT_BOUNDS = {
  max: { min: 4, max: 4096, fallback: 64 },
  queuePackets: { min: 1, max: 1024, fallback: 32 },
  queueBytes: { min: 1, max: 1048576, fallback: 65536 },
  queueTtlMs: { min: 1, max: 60000, fallback: 1000 },
  rebuildWaitMs: { min: 100, max: 60000, fallback: 3000 },
  udpIdleMs: { min: 1000, max: 600000, fallback: 60000 },
  udpAssociateIdleMs: { min: 1000, max: 600000, fallback: 120000 },
};

export function clampUdpLimit(value, bound) {
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isSafeInteger(n) || n < bound.min || n > bound.max) return bound.fallback;
  return n;
}

export function normalizeUdpLimits(raw = {}) {
  return {
    max: clampUdpLimit(raw.max, UDP_LIMIT_BOUNDS.max),
    queuePackets: clampUdpLimit(raw.queuePackets, UDP_LIMIT_BOUNDS.queuePackets),
    queueBytes: clampUdpLimit(raw.queueBytes, UDP_LIMIT_BOUNDS.queueBytes),
    queueTtlMs: clampUdpLimit(raw.queueTtlMs, UDP_LIMIT_BOUNDS.queueTtlMs),
  };
}

export function clampRebuildWaitMs(value) {
  return clampUdpLimit(value, UDP_LIMIT_BOUNDS.rebuildWaitMs);
}

const KEY_SEP = "\x1f";

export function canonicalHost(host) {
  const bare = String(host ?? "").trim().replace(/^\[|\]$/g, "");
  return bare.includes(":") ? bare.toLowerCase() : bare;
}

export function canonicalTuple(spec = {}) {
  if (spec.src != null || (spec.dst != null && spec.sport != null && spec.mode == null && spec.from == null && spec.kind == null)) {
    if (spec.src != null) {
      return `${canonicalHost(spec.src)}:${Number(spec.sport)}>${canonicalHost(spec.dst)}:${Number(spec.dport)}`;
    }
  }
  if (spec.from != null) {
    return `${canonicalHost(spec.from)}:${Number(spec.fromPort)}>${canonicalHost(spec.dst ?? spec.dest)}:${Number(spec.dport ?? spec.destPort ?? spec.port)}`;
  }
  const kind = spec.kind || (spec.mode === "direct" ? "d" : spec.mode === "proxy" ? "p" : "u");
  return `${kind}:${canonicalHost(spec.dst ?? spec.dest ?? spec.host)}:${Number(spec.dport ?? spec.port)}`;
}

export function makeFlowKey({ entry, owner, epoch, tuple }) {
  if (entry == null || owner == null || epoch == null || tuple == null || tuple === "") {
    throw new Error("incomplete UDP flow key");
  }
  return [String(entry), String(owner), String(epoch), String(tuple)].join(KEY_SEP);
}

export function parseFlowKey(key) {
  const parts = String(key).split(KEY_SEP);
  if (parts.length !== 4) return null;
  const [entry, owner, epoch, tuple] = parts;
  return { entry, owner, epoch, tuple };
}

let ownerSeq = 0;
export function nextUdpOwner(prefix) {
  ownerSeq += 1;
  return `${String(prefix || "udp")}-${ownerSeq}`;
}

function settleOnce(item, outcome) {
  if (!item || item.done) return false;
  item.done = true;
  try {
    item.settle(outcome);
  } catch {
    /* settle must not throw into the table */
  }
  return true;
}

let tableSeq = 0;

export function createUdpFlowTable({
  limits = () => ({}),
  now = () => Date.now(),
  onRelease = null,
} = {}) {
  const tableId = `udp-flow-table-${++tableSeq}`;
  const live = new Map();
  const retired = new Map(); // generation -> slot (budget still held)
  const stats = {
    opens: 0,
    evicted: 0,
    droppedOverflow: 0,
    droppedTtl: 0,
    capRejected: 0,
    submitted: 0,
    dnsSubmitted: 0,
    echoSubmitted: 0,
    lateDropped: 0,
    staleWrites: 0,
  };
  let genClock = 0;
  let legalClock = 0;
  let closed = false;
  let timer = null;
  let timerDelay = 0;

  const readLimits = () => normalizeUdpLimits(typeof limits === "function" ? limits() || {} : limits || {});

  const occupancy = () => live.size + retired.size;

  const ledger = () => {
    const lim = readLimits();
    let queuedPackets = 0;
    let queuedBytes = 0;
    let inflightWrites = 0;
    const visit = (slot) => {
      queuedPackets += slot.queue.length;
      queuedBytes += slot.queuedBytes;
      if (slot.inflight) inflightWrites += 1;
    };
    for (const slot of live.values()) visit(slot);
    for (const slot of retired.values()) visit(slot);
    return {
      tableId,
      timerOwner: tableId,
      timerRunning: Boolean(timer),
      scanGranularityMs: timerDelay || scanDelay(lim.queueTtlMs),
      live: live.size,
      retired: retired.size,
      occupancy: occupancy(),
      max: lim.max,
      queuedPackets,
      queuedBytes,
      queueBytesCapIfFull: lim.max * lim.queueBytes,
      inflightWrites,
      note: "queueBytesCapIfFull is live-queue bound only (default 64*65536=4MiB), not process RSS",
    };
  };

  const scanDelay = (ttl) => Math.max(25, Math.min(250, Math.floor(Number(ttl) / 4) || 25));

  const stopTimer = () => {
    if (!timer) return;
    clearInterval(timer);
    timer = null;
    timerDelay = 0;
  };

  let runSweep = () => {};
  const armTimer = () => {
    if (closed) return;
    const delay = scanDelay(readLimits().queueTtlMs);
    if (timer && timerDelay === delay) return;
    stopTimer();
    timerDelay = delay;
    timer = setInterval(() => {
      try {
        runSweep();
      } catch {
        /* sweep must not kill the process */
      }
    }, delay);
    timer.unref?.();
  };

  const dropExpired = (slot) => {
    const ttl = readLimits().queueTtlMs;
    const t = now();
    const keep = [];
    for (const item of slot.queue) {
      if (t - item.at >= ttl) {
        slot.queuedBytes -= item.data.length;
        stats.droppedTtl += 1;
        settleOnce(item, { dropped: "ttl" });
      } else keep.push(item);
    }
    slot.queue = keep;
  };

  const notifyRelease = (slot, reason) => {
    const info = {
      key: slot.key,
      entry: slot.entry,
      owner: slot.owner,
      epoch: slot.epoch,
      generation: slot.generation,
      reason,
    };
    try {
      slot.onRelease?.(info);
    } catch {
      /* hook must not throw into the table */
    }
    try {
      onRelease?.(info);
    } catch {
      /* hook must not throw into the table */
    }
  };

  const releaseBudget = (slot, reason) => {
    if (slot.budgetReleased) return;
    slot.budgetReleased = true;
    slot.phase = "dead";
    if (live.get(slot.key) === slot) live.delete(slot.key);
    if (retired.get(slot.generation) === slot) retired.delete(slot.generation);
    notifyRelease(slot, reason || "released");
  };

  const retire = (slot, reason) => {
    if (!slot || slot.phase === "dead" || slot.phase === "retired") {
      if (slot?.phase === "retired") return;
      return;
    }
    const pendingOpen = slot.phase === "opening" && slot.openingPending;
    const pendingWrite = Boolean(slot.inflight);
    for (const item of slot.queue) settleOnce(item, { dropped: reason || "closed" });
    slot.queue = [];
    slot.queuedBytes = 0;
    // Logical settle of a dequeued inflight item is independent of the
    // underlying write() finishing. Budget stays reserved while inflight remains.
    if (slot.inflight) settleOnce(slot.inflight, { dropped: reason || "closed" });
    const handle = slot.handle;
    slot.handle = null;
    if (live.get(slot.key) === slot) live.delete(slot.key);
    try {
      handle?.close();
    } catch {
      /* already closed */
    }
    if (pendingOpen || pendingWrite) {
      slot.phase = "retired";
      retired.set(slot.generation, slot);
      notifyRelease(slot, reason || "retired");
      return;
    }
    slot.phase = "dead";
    releaseBudget(slot, reason || "closed");
  };

  const maybeFinishRetired = (slot) => {
    if (!slot || slot.phase !== "retired") return;
    if (slot.openingPending || slot.inflight) return;
    releaseBudget(slot, "retired-settled");
  };

  const evictLruLive = (reason = "evicted", { mustFreeBudget = false } = {}) => {
    let coldest = null;
    for (const slot of live.values()) {
      if (slot.phase === "dead") continue;
      const pending = (slot.phase === "opening" && slot.openingPending) || Boolean(slot.inflight);
      if (mustFreeBudget && pending) continue;
      if (!coldest || (slot.legalSeq < coldest.legalSeq) || (slot.legalSeq === coldest.legalSeq && (slot.lastLegalAt < coldest.lastLegalAt || (slot.lastLegalAt === coldest.lastLegalAt && slot.generation < coldest.generation)))) {
        coldest = slot;
      }
    }
    if (!coldest) return false;
    const occ = occupancy();
    retire(coldest, reason);
    stats.evicted += 1;
    return !mustFreeBudget || occupancy() < occ;
  };

  const converge = () => {
    const max = readLimits().max;
    while (live.size && occupancy() > max) {
      evictLruLive("converge");
    }
  };

  runSweep = () => {
    if (closed) return;
    converge();
    for (const slot of live.values()) dropExpired(slot);
    armTimer();
  };

  const flush = async (slot) => {
    if (slot.flushing) return;
    if (slot.phase !== "open") return;
    slot.flushing = true;
    try {
      while (live.get(slot.key) === slot && slot.phase === "open" && slot.handle) {
        dropExpired(slot);
        const item = slot.queue.shift();
        if (!item) break;
        slot.queuedBytes -= item.data.length;
        slot.inflight = item;
        try {
          await slot.handle.write(item.data);
          const stillMine = live.get(slot.key) === slot && slot.phase === "open";
          slot.inflight = null;
          if (!stillMine) {
            if (item.done) stats.staleWrites += 1;
            else {
              stats.staleWrites += 1;
              settleOnce(item, { dropped: "stale" });
            }
            maybeFinishRetired(slot);
            return;
          }
          if (settleOnce(item, { submitted: true })) {
            stats.submitted += 1;
            if (slot.dns) stats.dnsSubmitted += 1;
            else stats.echoSubmitted += 1;
            slot.submitted += 1;
            slot.lastLegalAt = now();
            slot.legalSeq = ++legalClock;
          }
        } catch (err) {
          slot.inflight = null;
          settleOnce(item, { dropped: "write", error: err });
          if (slot.phase === "open" && live.get(slot.key) === slot) {
            retire(slot, "write");
          } else {
            maybeFinishRetired(slot);
          }
          return;
        }
      }
    } finally {
      slot.flushing = false;
      if (slot.phase === "open" && live.get(slot.key) === slot && slot.queue.length) void flush(slot);
      else maybeFinishRetired(slot);
    }
  };

  const begin = async (slot, open) => {
    const deliver = (chunk) => {
      if (live.get(slot.key) !== slot || slot.phase === "dead" || slot.phase === "retired") return;
      slot.lastLegalAt = now();
      slot.legalSeq = ++legalClock;
      slot.onMessage?.(Buffer.from(chunk));
    };
    let handle;
    try {
      handle = await open(deliver);
    } catch {
      slot.openingPending = false;
      if (slot.phase === "retired") {
        for (const item of slot.queue) settleOnce(item, { dropped: "open" });
        slot.queue = [];
        slot.queuedBytes = 0;
        maybeFinishRetired(slot);
        return;
      }
      for (const item of slot.queue) settleOnce(item, { dropped: "open" });
      slot.queue = [];
      slot.queuedBytes = 0;
      if (live.get(slot.key) === slot) live.delete(slot.key);
      slot.phase = "dead";
      releaseBudget(slot, "open");
      return;
    }
    slot.openingPending = false;
    if (live.get(slot.key) !== slot || slot.phase === "dead" || slot.phase === "retired") {
      stats.lateDropped += 1;
      try {
        handle?.close();
      } catch {
        /* already closed */
      }
      maybeFinishRetired(slot);
      return;
    }
    slot.handle = handle;
    slot.phase = "open";
    stats.opens += 1;
    if (handle?.done) {
      void Promise.resolve(handle.done).then(
        () => {
          if (live.get(slot.key) === slot && slot.phase === "open") retire(slot, "eof");
          else maybeFinishRetired(slot);
        },
        () => {
          if (live.get(slot.key) === slot && slot.phase === "open") retire(slot, "eof");
          else maybeFinishRetired(slot);
        },
      );
    }
    await flush(slot);
  };

  const place = (slot, payload) => {
    dropExpired(slot);
    if (slot.phase === "dead" || slot.phase === "retired") return null;
    const lim = readLimits();
    if (slot.queue.length >= lim.queuePackets || slot.queuedBytes + payload.length > lim.queueBytes) {
      stats.droppedOverflow += 1;
      return { overflow: true, generation: slot.generation };
    }
    let settle;
    const settled = new Promise((resolve) => {
      settle = resolve;
    });
    const item = { data: payload, at: now(), settle, settled, done: false };
    slot.queue.push(item);
    slot.queuedBytes += payload.length;
    return { item, generation: slot.generation };
  };

  const matches = (slot, query = {}) => {
    if (query.entry != null && String(slot.entry) !== String(query.entry)) return false;
    if (query.owner != null && String(slot.owner) !== String(query.owner)) return false;
    if (query.epoch != null && String(slot.epoch) !== String(query.epoch)) return false;
    if (query.key != null && slot.key !== query.key) return false;
    if (query.generation != null && slot.generation !== query.generation) return false;
    return true;
  };

  const table = {
    submit({ entry, owner, epoch, tuple, key, data, open, onMessage, onRelease: slotRelease, dns = false }) {
      if (closed) {
        return { accepted: false, reason: "closed", generation: 0, queued: false, settled: Promise.resolve({ dropped: "closed" }) };
      }
      const flowKey = key || makeFlowKey({ entry, owner, epoch, tuple });
      const payload = Buffer.from(data ?? []);
      armTimer();
      converge();
      let slot = live.get(flowKey);
      if (!slot) {
        const max = readLimits().max;
        while (occupancy() >= max) {
          if (!evictLruLive("evicted", { mustFreeBudget: true })) break;
        }
        if (occupancy() >= max) {
          stats.capRejected += 1;
          return { accepted: false, reason: "cap", generation: 0, queued: false, settled: Promise.resolve({ dropped: "cap" }) };
        }
        const generation = ++genClock;
        slot = {
          key: flowKey,
          entry: entry ?? parseFlowKey(flowKey)?.entry,
          owner: owner ?? parseFlowKey(flowKey)?.owner,
          epoch: epoch ?? parseFlowKey(flowKey)?.epoch,
          dns: dns === true,
          generation,
          phase: "opening",
          handle: null,
          queue: [],
          queuedBytes: 0,
          submitted: 0,
          flushing: false,
          openingPending: false,
          inflight: null,
          onMessage,
          onRelease: slotRelease,
          lastLegalAt: now(),
          legalSeq: 0,
          budgetReleased: false,
        };
        live.set(flowKey, slot);
        const placed = place(slot, payload);
        if (!placed || placed.overflow) {
          if (live.get(flowKey) === slot) live.delete(flowKey);
          slot.phase = "dead";
          releaseBudget(slot, "overflow");
          return { accepted: false, reason: "overflow", generation, queued: false, settled: Promise.resolve({ dropped: "overflow" }) };
        }
        slot.openingPending = true;
        slot.opening = begin(slot, open);
        return { accepted: true, reason: "queued", generation, queued: true, settled: placed.item.settled, key: flowKey };
      }
      if (owner != null && String(slot.owner) !== String(owner)) {
        return { accepted: false, reason: "owner", generation: slot.generation, queued: false, settled: Promise.resolve({ dropped: "owner" }) };
      }
      const placed = place(slot, payload);
      if (!placed || placed.overflow) {
        return { accepted: false, reason: "overflow", generation: slot.generation, queued: false, settled: Promise.resolve({ dropped: "overflow" }) };
      }
      if (slot.phase === "open") void flush(slot);
      return { accepted: true, reason: "queued", generation: slot.generation, queued: true, settled: placed.item.settled, key: flowKey };
    },
    closeOwned(query = {}) {
      if (query.owner == null && query.key == null && query.entry == null) return 0;
      let n = 0;
      for (const slot of [...live.values()]) {
        if (matches(slot, query)) {
          retire(slot, "close");
          n += 1;
        }
      }
      return n;
    },
    closeKey(key, query = {}) {
      const slot = live.get(key);
      if (!slot) return false;
      if (!matches(slot, { ...query, key })) return false;
      retire(slot, "close");
      return true;
    },
    sweep() {
      runSweep();
    },
    generationOf(key) {
      return live.get(key)?.generation || 0;
    },
    size() {
      return live.size;
    },
    occupancy,
    ledger,
    stats() {
      return { ...stats, ...ledger() };
    },
    timerOwner: () => ({ name: "lexis-udp-flow-table", tableId, running: Boolean(timer), delayMs: timerDelay }),
    shutdown() {
      closed = true;
      stopTimer();
      for (const slot of [...live.values()]) retire(slot, "shutdown");
    },
  };
  return table;
}

export function datagramFlowHandle(socket, { port, host, deliver }) {
  let finished = false;
  const done = new Promise((resolve) => {
    const fin = () => {
      if (finished) return;
      finished = true;
      resolve();
    };
    socket.on("end", fin);
    socket.on("error", fin);
    socket.on("close", fin);
  });
  socket.on("message", (msg) => deliver(msg));
  return {
    write(data) {
      return new Promise((resolve, reject) => {
        try {
          socket.send(Buffer.from(data), port, host, (err) => (err ? reject(err) : resolve()));
        } catch (err) {
          reject(err);
        }
      });
    },
    close() {
      try {
        socket.close();
      } catch {
        /* already closed */
      }
    },
    done,
  };
}

export function streamFlowHandle(stream, { deliver }) {
  let closed = false;
  const done = (async () => {
    try {
      for (;;) {
        const chunk = await stream.read();
        if (!chunk) return;
        deliver(chunk);
      }
    } finally {
      closed = true;
    }
  })();
  return {
    write(data) {
      return Promise.resolve(stream.write(Buffer.from(data)));
    },
    close() {
      try {
        const result = stream.close();
        if (result && typeof result.then === "function") result.catch(() => undefined);
      } catch {
        /* already closed */
      }
    },
    done,
  };
}

export function acceptUdpDatagram(table, spec) {
  return table.submit(spec);
}
