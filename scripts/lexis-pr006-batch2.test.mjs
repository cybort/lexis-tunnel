import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { buildUdpPacket, createEngine, parseIpv4, parseUdp } from "../public/agent/lexis-tun.mjs";
import { createUdpFlowTable, makeFlowKey, canonicalTuple } from "../public/agent/lexis-udp-flow.mjs";

const SRC = "10.7.0.1";
const DST = "45.67.89.10";
const SPORT = 40000;
const DPORT = 9;

function udpPacket(payload, { sport = SPORT, dport = DPORT } = {}) {
  return buildUdpPacket({ src: SRC, dst: DST, sport, dport, payload: Buffer.from(payload) });
}

function parseEmitted(buf) {
  const ip = parseIpv4(buf);
  assert.ok(ip, "emit must be a readable IPv4 packet");
  const udp = parseUdp(ip.payload);
  assert.ok(udp, "emit must be UDP");
  return { ip, udp };
}

function injectableDial({ write } = {}) {
  const dials = [];
  const dialUdp = async (host, port) => {
    const ee = new EventEmitter();
    const sock = {
      host,
      port,
      sent: [],
      send(data, _port, _host, cb) {
        sock.sent.push(Buffer.from(data));
        const run = write ? write(data) : Promise.resolve();
        Promise.resolve(run).then(() => cb?.(), (err) => cb?.(err));
      },
      on(ev, fn) {
        ee.on(ev, fn);
      },
      emit(ev, ...args) {
        ee.emit(ev, ...args);
      },
      close() {
        ee.emit("close");
      },
    };
    dials.push(sock);
    return sock;
  };
  return { dialUdp, dials };
}

test("createEngine.push of a real IPv4 UDP packet dials once, writes the payload, and emits a return packet", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 8, queuePackets: 8, queueBytes: 4096, queueTtlMs: 1000 }) });
  try {
    const { dialUdp, dials } = injectableDial();
    const emitted = [];
    const engine = createEngine({
      udpTable: table,
      udpMax: 8,
      udpIdleMs: 60000,
      dialUdp,
      emit: (pkt) => emitted.push(pkt),
    });
    await engine.push(udpPacket("hello"));
    assert.equal(dials.length, 1);
    assert.equal(dials[0].host, DST);
    assert.equal(dials[0].port, DPORT);
    assert.deepEqual(Buffer.concat(dials[0].sent).toString(), "hello");
    dials[0].emit("message", Buffer.from("world"));
    await delay(10);
    assert.equal(emitted.length, 1);
    const back = parseEmitted(emitted[0]);
    assert.equal(back.ip.src, DST);
    assert.equal(back.ip.dst, SRC);
    assert.equal(back.udp.sport, DPORT);
    assert.equal(back.udp.dport, SPORT);
    assert.equal(back.udp.data.toString(), "world");
    engine.close();
  } finally {
    table.shutdown();
  }
});

test("two concurrent engine.push on the same IPv4 five-tuple call dialUdp once", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 8, queuePackets: 8, queueBytes: 4096, queueTtlMs: 1000 }) });
  try {
    let openGate;
    const gate = new Promise((resolve) => {
      openGate = resolve;
    });
    const { dialUdp, dials } = injectableDial();
    const delayedDial = async (host, port) => {
      await gate;
      return dialUdp(host, port);
    };
    const engine = createEngine({
      udpTable: table,
      udpMax: 8,
      udpIdleMs: 60000,
      dialUdp: delayedDial,
      emit: () => undefined,
    });
    const a = engine.push(udpPacket("p0"));
    const b = engine.push(udpPacket("p1"));
    await delay(10);
    assert.equal(dials.length, 0);
    openGate();
    await Promise.all([a, b]);
    assert.equal(dials.length, 1);
    assert.deepEqual(dials[0].sent.map((buf) => buf.toString()).sort(), ["p0", "p1"]);
    engine.close();
  } finally {
    table.shutdown();
  }
});

test("old tun generation late write-fail does not close or forget a new generation of the same tuple", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 8, queuePackets: 8, queueBytes: 4096, queueTtlMs: 1000 }) });
  try {
    const { dialUdp, dials } = injectableDial();
    // Per-socket hanging send, so g1's late failure cannot complete g2's write.
    const origDial = dialUdp;
    const hangingDial = async (host, port) => {
      const sock = await origDial(host, port);
      sock.release = null;
      sock.send = (data, _port, _host, cb) => {
        sock.sent.push(Buffer.from(data));
        new Promise((resolve, reject) => {
          sock.release = (err) => (err ? reject(err) : resolve());
        }).then(() => cb?.(), (err) => cb?.(err));
      };
      return sock;
    };
    const emitted = [];
    const engine = createEngine({
      udpTable: table,
      udpMax: 8,
      udpIdleMs: 60000,
      dialUdp: hangingDial,
      emit: (pkt) => emitted.push(pkt),
    });
    const first = engine.push(udpPacket("g1"));
    await delay(20);
    assert.equal(dials.length, 1);
    const scope = engine.udpFlowScope();
    const key = makeFlowKey({
      ...scope,
      tuple: canonicalTuple({ src: SRC, sport: SPORT, dst: DST, dport: DPORT }),
    });
    const gen1 = table.generationOf(key);
    assert.ok(gen1 > 0);
    assert.equal(table.stats().inflightWrites, 1);
    table.closeKey(key, { ...scope, generation: gen1 });
    const firstOutcome = await Promise.race([first, delay(80).then(() => "TIMEOUT")]);
    // engine.push itself doesn't return the table settled promise; it awaits outcome.settled internally.
    // After close, occupancy must still hold the hung write, and the first push should complete (settled).
    assert.notEqual(firstOutcome, "TIMEOUT");
    assert.equal(table.size(), 0);
    assert.equal(table.occupancy(), 1);
    assert.equal(table.generationOf(key), 0);

    const second = engine.push(udpPacket("g2"));
    await delay(20);
    // g2 should have started a new open; its write also hangs on the same write hook until we distinguish sockets.
    assert.ok(dials.length >= 1);
    const gen2 = table.generationOf(key);
    assert.ok(gen2 > 0);
    assert.notEqual(gen2, gen1);
    assert.equal(table.closeKey(key, { ...scope, generation: gen1 }), false);
    assert.equal(table.generationOf(key), gen2);

    assert.equal(typeof dials[0].release, "function");
    dials[0].release(new Error("g1 write failed"));
    await delay(30);
    assert.equal(table.generationOf(key), gen2);

    // g2 may still be hanging on write if it shared the first hanging hook. Use the latest dial socket for replies.
    const sock2 = dials[dials.length - 1];
    sock2.release?.();
    await delay(15);
    sock2.emit("message", Buffer.from("from-g2"));
    await delay(15);
    assert.ok(emitted.some((pkt) => parseEmitted(pkt).udp.data.toString() === "from-g2"));
    engine.close();
  } finally {
    table.shutdown();
  }
});

test("batch2 does not extend the IPv6 engine; a v6 packet is still no_ipv6_engine", async () => {
  const table = createUdpFlowTable({ limits: () => ({ max: 8, queuePackets: 8, queueBytes: 4096, queueTtlMs: 1000 }) });
  try {
    let dials = 0;
    const drops = [];
    const engine = createEngine({
      udpTable: table,
      dialUdp: async () => {
        dials += 1;
        throw new Error("should not dial v6");
      },
      emit: () => undefined,
      onDrop6: (info) => drops.push(info),
    });
    const v6 = Buffer.alloc(48);
    v6[0] = 0x60;
    v6[6] = 17;
    await engine.push(v6);
    assert.equal(dials, 0);
    assert.ok(drops.length >= 1);
    assert.equal(drops[0].reason, "no_ipv6_engine");
    engine.close();
  } finally {
    table.shutdown();
  }
});
