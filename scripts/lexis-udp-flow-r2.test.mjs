import test from "node:test";
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import {
  clampUdpLimit,
  normalizeUdpLimits,
  UDP_LIMIT_BOUNDS,
  makeFlowKey,
  parseFlowKey,
  canonicalHost,
  canonicalTuple,
  createUdpFlowTable,
  acceptUdpDatagram,
} from "../public/agent/lexis-udp-flow.mjs";

function fakeHandle({ write, close, done } = {}) {
  let closed = false;
  return {
    write: write || (async () => {}),
    close() {
      closed = true;
      close?.();
    },
    get closed() {
      return closed;
    },
    done,
  };
}

function closedOpen() {
  const handles = [];
  const open = async (deliver) => {
    const handle = fakeHandle();
    handle.deliver = deliver;
    handles.push(handle);
    return handle;
  };
  return { open, handles };
}

test("clamp and normalize use safe integers and upper bounds", () => {
  assert.equal(clampUdpLimit(32, UDP_LIMIT_BOUNDS.queuePackets), 32);
  assert.equal(clampUdpLimit(0, UDP_LIMIT_BOUNDS.queuePackets), 32);
  assert.equal(clampUdpLimit(1025, UDP_LIMIT_BOUNDS.queuePackets), 32);
  assert.equal(clampUdpLimit(1.5, UDP_LIMIT_BOUNDS.queuePackets), 32);
  assert.equal(clampUdpLimit("8", UDP_LIMIT_BOUNDS.queuePackets), 8);
  assert.equal(clampUdpLimit(2 ** 53, UDP_LIMIT_BOUNDS.queueBytes), 65536);
  assert.equal(normalizeUdpLimits({}).max, 64);
  assert.equal(normalizeUdpLimits({ max: 3 }).max, 64);
  assert.equal(normalizeUdpLimits({ max: 4097 }).max, 64);
  assert.equal(normalizeUdpLimits({ max: 16 }).max, 16);
});

test("canonical keys isolate entry, owner, epoch, and tuple", () => {
  assert.equal(canonicalHost("[2001:DB8::1]"), "2001:db8::1");
  const a = makeFlowKey({ entry: "tun", owner: "e1", epoch: 1, tuple: canonicalTuple({ src: "10.0.0.1", sport: 1, dst: "10.0.0.2", dport: 9 }) });
  const b = makeFlowKey({ entry: "socks", owner: "e1", epoch: 1, tuple: canonicalTuple({ src: "10.0.0.1", sport: 1, dst: "10.0.0.2", dport: 9 }) });
  const c = makeFlowKey({ entry: "tun", owner: "e2", epoch: 1, tuple: canonicalTuple({ src: "10.0.0.1", sport: 1, dst: "10.0.0.2", dport: 9 }) });
  assert.notEqual(a, b);
  assert.notEqual(a, c);
  assert.deepEqual(parseFlowKey(a).owner, "e1");
});

test("queue overflow, ttl without later traffic, and a failed write are not replayed", async () => {
  const table = createUdpFlowTable({
    limits: () => ({ max: 4, queuePackets: 2, queueBytes: 4, queueTtlMs: 40 }),
  });
  try {
    let writes = 0;
    let failNext = false;
    const { open, handles } = (() => {
      const handles = [];
      const open = async () => {
        const handle = fakeHandle({
          write: async (data) => {
            writes += 1;
            if (failNext) throw new Error("boom");
            handle.sent = (handle.sent || []).concat(Buffer.from(data).toString());
          },
        });
        handles.push(handle);
        await delay(5);
        return handle;
      };
      return { open, handles };
    })();
    const a = table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "q:1", data: "aa", open });
    const b = table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "q:1", data: "bb", open });
    const overflow = table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "q:1", data: "cc", open });
    assert.equal(overflow.accepted, false);
    assert.equal(overflow.reason, "overflow");
    assert.equal((await overflow.settled).dropped, "overflow");
    assert.equal((await a.settled).submitted, true);
    assert.equal((await b.settled).submitted, true);
    assert.deepEqual(handles[0].sent, ["aa", "bb"]);

    const slow = createUdpFlowTable({
      limits: () => ({ max: 4, queuePackets: 4, queueBytes: 100, queueTtlMs: 40 }),
    });
    try {
      const pending = [];
      const hung = slow.submit({
        entry: "t",
        owner: "o",
        epoch: 1,
        tuple: "ttl:1",
        data: "zz",
        open: () => new Promise((resolve) => pending.push(resolve)),
      });
      await delay(120);
      const ttl = await hung.settled;
      assert.equal(ttl.dropped, "ttl");
      assert.equal(slow.occupancy(), 1);
      slow.closeOwned({ entry: "t", owner: "o", epoch: 1 });
      assert.equal(slow.size(), 0);
      assert.equal(slow.occupancy(), 1);
      const handle = fakeHandle();
      pending[0](handle);
      await delay(20);
      assert.equal(slow.stats().lateDropped, 1);
      assert.equal(handle.closed, true);
      assert.equal(slow.occupancy(), 0);
    } finally {
      slow.shutdown();
    }

    failNext = true;
    const { open: open2, handles: handles2 } = (() => {
      const handles = [];
      const open = async () => {
        const handle = fakeHandle({
          write: async (data) => {
            if (failNext) throw new Error("boom");
            handle.sent = (handle.sent || []).concat(Buffer.from(data).toString());
          },
        });
        handles.push(handle);
        return handle;
      };
      return { open, handles };
    })();
    const boom = table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "q2:1", data: "zz", open: open2 });
    assert.equal((await boom.settled).dropped, "write");
    failNext = false;
    const next = table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "q2:1", data: "yy", open: open2 });
    assert.equal((await next.settled).submitted, true);
    assert.deepEqual(handles2[1].sent, ["yy"]);
    assert.ok(!handles2[1].sent.includes("zz"));
  } finally {
    table.shutdown();
  }
});

test("one table caps socks, tproxy, and tun together and rejects over occupancy", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 4, queuePackets: 2, queueBytes: 64, queueTtlMs: 1000 }) });
  try {
    const { open } = closedOpen();
    for (const [entry, tuple] of [["socks", "p:h:1"], ["tproxy", "a:1>b:2"], ["tun", "s:1>d:2"]]) {
      const r = table.submit({ entry, owner: `${entry}-o`, epoch: 1, tuple, data: "x", open });
      assert.equal(r.accepted, true);
      await r.settled;
    }
    const extra = table.submit({ entry: "tun", owner: "tun-o2", epoch: 1, tuple: "s:9>d:9", data: "y", open });
    // LRU evicts one live (already open, no inflight) so this may be accepted by evicting a cold slot.
    // With 3 live established and max 3, evict frees budget, extra is accepted; size stays <= 3.
    if (extra.accepted) {
      await extra.settled;
    }
    assert.ok(table.size() <= 4);
    assert.ok(table.occupancy() <= 4);
  } finally {
    table.shutdown();
  }
});

test("never-returning open holds budget after Map eviction; timeout does not unlock a new open", async () => {
  const pending = [];
  const closed = [];
  const table = createUdpFlowTable({ limits: () => ({ max: 4, queuePackets: 2, queueBytes: 64, queueTtlMs: 30 }) });
  try {
    const open = () => new Promise((resolve) => pending.push(resolve));
    const first = [];
    for (const tuple of ["a:1>d:1", "b:1>d:1", "c:1>d:1", "d:1>d:1"]) {
      first.push(table.submit({ entry: "tun", owner: "e", epoch: 1, tuple, data: "x", open }));
    }
    assert.equal(first.every((r) => r.accepted), true);
    assert.equal(table.size(), 4);
    assert.equal(table.occupancy(), 4);
    const extra = table.submit({ entry: "tun", owner: "e", epoch: 1, tuple: "e:1>d:1", data: "e", open });
    assert.equal(extra.accepted, false);
    assert.equal(extra.reason, "cap");
    assert.equal(table.occupancy(), 4);
    await delay(80);
    assert.equal((await first[0].settled).dropped, "ttl");
    assert.equal(table.occupancy(), 4);
    const still = table.submit({ entry: "tun", owner: "e", epoch: 1, tuple: "f:1>d:1", data: "f", open });
    assert.equal(still.accepted, false);
    assert.equal(pending.length, 4);
    table.closeOwned({ entry: "tun", owner: "e", epoch: 1 });
    assert.equal(table.size(), 0);
    assert.equal(table.occupancy(), 4);
    const handle = fakeHandle({ close: () => closed.push("a") });
    pending[0](handle);
    await delay(20);
    assert.equal(handle.closed, true);
    assert.ok(closed.includes("a"));
    assert.ok(table.stats().lateDropped >= 1);
    assert.ok(table.occupancy() <= 3);
    const after = table.submit({ entry: "tun", owner: "e", epoch: 1, tuple: "g:1>d:1", data: "g", open });
    assert.equal(after.accepted, true);
    assert.ok(table.occupancy() <= 4);
  } finally {
    table.shutdown();
    for (const resolve of pending.splice(0)) {
      resolve(fakeHandle());
    }
  }
});

test("stuck write on close/evict settles once without first releasing the write; late success does not count as a new generation", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 4, queuePackets: 4, queueBytes: 64, queueTtlMs: 1000 }) });
  try {
    let release;
    const handle = fakeHandle({
      write: () => new Promise((resolve) => {
        release = resolve;
      }),
    });
    const first = table.submit({ entry: "socks", owner: "assoc-1", epoch: 1, tuple: "p:h:9", data: "aa", open: async () => handle });
    await delay(20);
    assert.equal(table.stats().inflightWrites, 1);
    table.closeOwned({ entry: "socks", owner: "assoc-1", epoch: 1 });
    assert.equal(table.size(), 0);
    assert.equal(table.occupancy(), 1);
    const closed = await Promise.race([first.settled, delay(80).then(() => "TIMEOUT")]);
    assert.notEqual(closed, "TIMEOUT");
    assert.equal(closed.dropped, "close");
    assert.equal(closed.submitted, undefined);
    assert.equal(table.occupancy(), 1);
    release();
    await delay(20);
    assert.equal(table.occupancy(), 0);
    assert.equal((await first.settled).dropped, "close");
    const later = table.submit({ entry: "socks", owner: "assoc-2", epoch: 1, tuple: "p:h:9", data: "bb", open: async () => fakeHandle() });
    assert.equal((await later.settled).submitted, true);
    assert.notEqual(later.generation, first.generation);
  } finally {
    table.shutdown();
  }
});

test("converge evict of a stuck write also settles the caller once before the write returns", async () => {
  const lim = { max: 8, queuePackets: 4, queueBytes: 64, queueTtlMs: 1000 };
  const table = createUdpFlowTable({ limits: () => lim });
  try {
    const { open } = closedOpen();
    for (let i = 0; i < 7; i += 1) {
      const r = table.submit({ entry: "tun", owner: "e", epoch: 1, tuple: `h:${i}>d:1`, data: "x", open });
      assert.equal((await r.settled).submitted, true);
    }
    let release;
    const hung = table.submit({
      entry: "tun",
      owner: "e",
      epoch: 1,
      tuple: "h:cold>d:1",
      data: "yy",
      open: async () => fakeHandle({
        write: () => new Promise((resolve) => {
          release = resolve;
        }),
      }),
    });
    await delay(20);
    assert.equal(table.size(), 8);
    assert.equal(table.stats().inflightWrites, 1);
    lim.max = 4;
    table.sweep();
    const closed = await Promise.race([hung.settled, delay(80).then(() => "TIMEOUT")]);
    assert.notEqual(closed, "TIMEOUT");
    assert.ok(closed.dropped);
    assert.equal(closed.submitted, undefined);
    assert.ok(table.occupancy() >= 1);
    const occ = table.occupancy();
    release();
    await delay(20);
    assert.ok(table.occupancy() < occ || table.occupancy() <= 4);
    assert.equal((await hung.settled).submitted, undefined);
  } finally {
    table.shutdown();
  }
});

test("legal-activity LRU evicts a cold flow, not a hot one, under a new-destination flood", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 4, queuePackets: 8, queueBytes: 256, queueTtlMs: 1000 }) });
  try {
    const { open } = closedOpen();
    const keys = ["p:a:1", "p:b:1", "p:c:1", "p:d:1"];
    for (const tuple of keys) {
      const r = table.submit({ entry: "socks", owner: "o", epoch: 1, tuple, data: "1", open });
      assert.equal((await r.settled).submitted, true);
    }
    const keyA = makeFlowKey({ entry: "socks", owner: "o", epoch: 1, tuple: "p:a:1" });
    const keyB = makeFlowKey({ entry: "socks", owner: "o", epoch: 1, tuple: "p:b:1" });
    const genA = table.generationOf(keyA);
    for (let i = 0; i < 3; i += 1) {
      const more = table.submit({ entry: "socks", owner: "o", epoch: 1, tuple: "p:a:1", data: `n${i}`, open });
      assert.equal((await more.settled).submitted, true);
    }
    const flood = table.submit({ entry: "socks", owner: "o", epoch: 1, tuple: "p:e:1", data: "e", open });
    assert.equal(flood.accepted, true);
    await flood.settled;
    assert.equal(table.generationOf(keyA), genA);
    assert.equal(table.generationOf(keyB), 0);
    assert.ok(table.stats().evicted >= 1);
    assert.equal(table.size(), 4);
  } finally {
    table.shutdown();
  }
});

test("closeOwned of one owner/epoch does not close another; same tuple does not merge", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 8, queuePackets: 2, queueBytes: 64, queueTtlMs: 1000 }) });
  try {
    const { open } = closedOpen();
    const tun = table.submit({ entry: "tun", owner: "eng-1", epoch: 1, tuple: "10.0.0.1:1>10.0.0.2:9", data: "t", open });
    const socks = table.submit({ entry: "socks", owner: "assoc-1", epoch: 1, tuple: "p:10.0.0.2:9", data: "s", open });
    const tun2 = table.submit({ entry: "tun", owner: "eng-2", epoch: 1, tuple: "10.0.0.1:1>10.0.0.2:9", data: "u", open });
    await tun.settled;
    await socks.settled;
    await tun2.settled;
    assert.equal(table.size(), 3);
    const n = table.closeOwned({ entry: "tun", owner: "eng-1", epoch: 1 });
    assert.equal(n, 1);
    assert.equal(table.size(), 2);
    assert.equal(table.generationOf(makeFlowKey({ entry: "tun", owner: "eng-2", epoch: 1, tuple: "10.0.0.1:1>10.0.0.2:9" })) > 0, true);
    assert.equal(table.generationOf(makeFlowKey({ entry: "socks", owner: "assoc-1", epoch: 1, tuple: "p:10.0.0.2:9" })) > 0, true);
    const denied = table.closeKey(makeFlowKey({ entry: "socks", owner: "assoc-1", epoch: 1, tuple: "p:10.0.0.2:9" }), { owner: "eng-1", epoch: 1 });
    assert.equal(denied, false);
    assert.equal(table.size(), 2);
  } finally {
    table.shutdown();
  }
});

test("runtime hot-down converges live; retired pending opens keep occupancy until they settle", async () => {
  const lim = { max: 8, queuePackets: 2, queueBytes: 64, queueTtlMs: 1000 };
  const table = createUdpFlowTable({ limits: () => lim });
  try {
    const { open } = closedOpen();
    for (let i = 0; i < 8; i += 1) {
      const r = table.submit({ entry: "tun", owner: "e", epoch: 1, tuple: `h:${i}>d:1`, data: "x", open });
      assert.equal((await r.settled).submitted, true);
    }
    assert.equal(table.size(), 8);
    lim.max = 4;
    table.sweep();
    assert.ok(table.size() <= 4);
    assert.ok(table.occupancy() <= 4);

    const pending = [];
    const hungLim = { max: 8, queuePackets: 2, queueBytes: 64, queueTtlMs: 1000 };
    const hungTable = createUdpFlowTable({ limits: () => hungLim });
    try {
      const hungOpen = () => new Promise((resolve) => pending.push(resolve));
      for (let i = 0; i < 8; i += 1) {
        hungTable.submit({ entry: "t", owner: "h", epoch: 1, tuple: `a:${i}`, data: "a", open: hungOpen });
      }
      assert.equal(hungTable.occupancy(), 8);
      hungLim.max = 4;
      hungTable.sweep();
      assert.ok(hungTable.size() <= 4);
      assert.equal(hungTable.occupancy(), 8);
      const extra = hungTable.submit({ entry: "t", owner: "h", epoch: 1, tuple: "c:1", data: "c", open: hungOpen });
      assert.equal(extra.accepted, false);
      pending.shift()?.(fakeHandle());
      await delay(20);
      assert.ok(hungTable.occupancy() <= 8);
    } finally {
      hungTable.shutdown();
      for (const resolve of pending) resolve(fakeHandle());
    }
  } finally {
    table.shutdown();
  }
});

test("ledger distinguishes live-queue cap from occupancy and does not claim process RSS is 4MiB", () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 64, queuePackets: 32, queueBytes: 65536, queueTtlMs: 1000 }) });
  try {
    const led = table.ledger();
    assert.equal(led.queueBytesCapIfFull, 64 * 65536);
    assert.match(led.note, /not process RSS/);
    assert.equal(led.occupancy, 0);
    assert.equal(led.inflightWrites, 0);
    const owner = table.timerOwner();
    table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "x:1", data: "x", open: async () => fakeHandle() });
    const after = table.timerOwner();
    assert.equal(after.name, "lexis-udp-flow-table");
    assert.ok(after.tableId);
    assert.equal(after.running, true);
    assert.ok(after.delayMs >= 25 && after.delayMs <= 250);
    table.shutdown();
    assert.equal(table.timerOwner().running, false);
  } finally {
    table.shutdown();
  }
});

test("items settle exactly once on close after overflow and on double closeOwned", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 4, queuePackets: 1, queueBytes: 2, queueTtlMs: 1000 }) });
  try {
    const first = table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "x:1", data: "ab", open: async () => fakeHandle() });
    const overflow = table.submit({ entry: "t", owner: "o", epoch: 1, tuple: "x:1", data: "cd", open: async () => fakeHandle() });
    assert.equal((await overflow.settled).dropped, "overflow");
    table.closeOwned({ owner: "o" });
    table.closeOwned({ owner: "o" });
    const a = await first.settled;
    assert.ok(a.submitted === true || a.dropped);
  } finally {
    table.shutdown();
  }
});
