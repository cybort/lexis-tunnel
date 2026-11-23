import assert from "node:assert/strict";
import dgram from "node:dgram";
import net from "node:net";
import test from "node:test";
import {
  bindEngineEmitToSession,
  createMemoryWintunSession,
  pumpWintunSessionToEngine,
} from "../public/agent/windows/lexis-wintun-bridge.mjs";
import {
  buildDnsQuery,
  buildTcpPacket,
  buildUdpPacket,
  createEngine,
  createFakeIp,
  parseIpv4,
  parseTcp,
  parseUdp,
} from "../public/agent/lexis-tun.mjs";

const SYN = 0x02;
const ACK = 0x10;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, ms = 2000) {
  const end = Date.now() + ms;
  while (!fn() && Date.now() < end) await sleep(5);
  return fn();
}

const ctx = (overrides = {}) => ({
  adapterAddrs: ["10.7.0.2"],
  selfAddrs: ["10.7.0.2"],
  peerAddrs: ["203.0.113.8"],
  linkUp: true,
  decide: () => ({ action: "proxy", reason: "test" }),
  ...overrides,
});

test("TCP SYN through the Wintun session is pushed into createEngine and a real local socket answers", async () => {
  const server = await new Promise((resolve) => {
    const s = net.createServer((socket) => socket.on("error", () => socket.destroy()));
    s.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = server.address().port;
  const session = createMemoryWintunSession();
  session.start();
  const engine = createEngine({
    dialTcp: (host, p) => {
      assert.equal(host, "9.9.9.9");
      assert.equal(p, port);
      return new Promise((resolve, reject) => {
        const c = net.connect(port, "127.0.0.1", () => resolve(c));
        c.once("error", reject);
      });
    },
    dialUdp: async () => {
      throw new Error("udp");
    },
    emit: bindEngineEmitToSession(session),
    rtoMs: 5000,
  });
  session.inject(buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 47000, dport: port, seq: 9000, ack: 0, flags: SYN, window: 65535 }));
  const pumped = await pumpWintunSessionToEngine({ session, engine, context: ctx() });
  assert.equal(pumped.pushed, 1);
  let synAck = null;
  const end = Date.now() + 2000;
  while (Date.now() < end && !synAck) {
    await sleep(5);
    for (const packet of session.takeOutbound()) {
      const ip = parseIpv4(packet);
      const tcp = ip && parseTcp(ip.payload);
      if (tcp && (tcp.flags & SYN) && (tcp.flags & ACK)) synAck = { ip, tcp };
    }
  }
  assert.ok(synAck, "engine should emit SYN-ACK back onto the Wintun session");
  assert.equal(synAck.ip.src, "9.9.9.9");
  assert.equal(synAck.tcp.sport, port);
  engine.close();
  server.close();
});

test("UDP payload through the session reaches a real datagram socket via createEngine", async () => {
  const got = [];
  const server = dgram.createSocket("udp4");
  await new Promise((resolve) => server.bind(0, "127.0.0.1", resolve));
  const port = server.address().port;
  server.on("message", (msg, rinfo) => got.push({ msg, rinfo }));
  const session = createMemoryWintunSession();
  session.start();
  const engine = createEngine({
    dialTcp: async () => {
      throw new Error("tcp");
    },
    dialUdp: async (host, p) => {
      assert.equal(host, "9.9.9.9");
      assert.equal(p, port);
      const socket = dgram.createSocket("udp4");
      const original = socket.send.bind(socket);
      socket.send = (data, _port, _host, cb) => original(data, port, "127.0.0.1", cb);
      return socket;
    },
    emit: bindEngineEmitToSession(session),
  });
  session.inject(buildUdpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 47001, dport: port, payload: Buffer.from("hello-wintun") }));
  const pumped = await pumpWintunSessionToEngine({ session, engine, context: ctx() });
  assert.equal(pumped.pushed, 1);
  assert.ok(await waitFor(() => got.some((item) => item.msg.toString() === "hello-wintun")));
  engine.close();
  server.close();
});

test("DNS UDP 53 through the session is answered by the existing FakeIP engine path, not a mock dispatcher", async () => {
  const session = createMemoryWintunSession();
  session.start();
  const fakeIp = createFakeIp();
  const engine = createEngine({
    dialTcp: async () => {
      throw new Error("tcp");
    },
    dialUdp: async () => {
      throw new Error("udp should not be used for FakeIP A");
    },
    emit: bindEngineEmitToSession(session),
    fakeIp,
  });
  const query = buildDnsQuery("example.com", 1);
  session.inject(buildUdpPacket({ src: "10.9.0.2", dst: "1.1.1.1", sport: 53001, dport: 53, payload: query }));
  const pumped = await pumpWintunSessionToEngine({ session, engine, context: ctx() });
  assert.equal(pumped.pushed, 1);
  let answer = null;
  const end = Date.now() + 2000;
  while (Date.now() < end && !answer) {
    await sleep(5);
    for (const packet of session.takeOutbound()) {
      const ip = parseIpv4(packet);
      const udp = ip && parseUdp(ip.payload);
      if (ip?.src === "1.1.1.1" && udp?.sport === 53) answer = udp.data;
    }
  }
  assert.ok(answer, "FakeIP DNS answer should be emitted back to the session");
  assert.equal(answer.readUInt16BE(6) >= 1, true);
  const fromPacket = `${answer[answer.length - 4]}.${answer[answer.length - 3]}.${answer[answer.length - 2]}.${answer[answer.length - 1]}`;
  assert.equal(fakeIp.lookup(fromPacket), "example.com");
  engine.close();
});

test("fail-close and peer bypass are not pushed into the engine", async () => {
  const dials = [];
  const session = createMemoryWintunSession();
  session.start();
  const engine = createEngine({
    dialTcp: async (h, p) => {
      dials.push(`${h}:${p}`);
      throw new Error("no");
    },
    dialUdp: async () => {
      throw new Error("no");
    },
    emit: bindEngineEmitToSession(session),
  });
  session.inject(buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 1, dport: 443, seq: 1, ack: 0, flags: SYN }));
  session.inject(buildTcpPacket({ src: "10.9.0.2", dst: "203.0.113.8", sport: 2, dport: 443, seq: 1, ack: 0, flags: SYN }));
  const pumped = await pumpWintunSessionToEngine({
    session,
    engine,
    context: ctx({ linkUp: false }),
  });
  await sleep(20);
  assert.equal(pumped.pushed, 0);
  assert.equal(pumped.skipped, 2);
  assert.deepEqual(dials, []);
  engine.close();
  session.end();
});
