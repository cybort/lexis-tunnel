import assert from "node:assert/strict";
import dgram from "node:dgram";
import { readFileSync } from "node:fs";
import net from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  createAndroidVpnLifecycle,
} from "../public/agent/android/lexis-android-lifecycle.mjs";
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
import { framePacket, createIpcDecoder } from "../public/agent/windows/lexis-wintun-ipc.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const SYN = 0x02;
const ACK = 0x10;
const PSH = 0x08;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, ms = 2000) {
  const end = Date.now() + ms;
  while (!fn() && Date.now() < end) await sleep(5);
  return fn();
}

function goReady(life, extras = {}) {
  assert.equal(life.onPrepareResult(true).ok, true);
  assert.equal(life.onEstablish(true).ok, true);
  assert.equal(life.onForeground(true).ok, true);
  for (const sock of extras.sockets || []) life.registerSocket(sock);
  for (const th of extras.threads || []) life.registerThread(th);
  assert.equal(life.onBridge(true).ready, true);
}

test("ACTION_STOP is honored while running and does not leave ready set; repeated cleanup is idempotent", () => {
  const life = createAndroidVpnLifecycle();
  const sock = { closed: false, close() { sock.closed = true; } };
  goReady(life, { sockets: [sock] });
  // A non-stop start while running must not clear ready (this is the prefix
  // that previously sat in front of ACTION_STOP and would have swallowed it).
  const ignored = life.onStartCommand("lexis.action.START");
  assert.equal(ignored.ready, true);
  assert.equal(ignored.ignored, true);
  const stopped = life.onStartCommand("lexis.action.STOP");
  assert.equal(stopped.ready, false);
  assert.equal(life.state.phase, "stopped");
  assert.equal(life.state.ready, false);
  assert.equal(life.state.bridgeConnected, false);
  assert.equal(sock.closed, true);
  const again = life.onStartCommand("lexis.action.STOP");
  assert.equal(again.ready, false);
  assert.equal(life.state.phase, "stopped");
  const third = life.stop();
  assert.equal(third.ready, false);
});

test("reverse-bridge exit shares cleanup and invalidates ready without waiting for the forward pump", () => {
  const life = createAndroidVpnLifecycle();
  const sock = { closed: false, close() { sock.closed = true; } };
  // A still-live forward pump is registered but has not exited.
  const forward = { exited: false };
  goReady(life, { sockets: [sock], threads: [forward] });
  const got = life.onReverseBridgeExit("packet-bridge reverse read failed");
  assert.equal(got.ready, false);
  assert.equal(life.state.ready, false);
  assert.equal(life.state.phase, "stopped");
  assert.equal(life.state.bridgeConnected, false);
  assert.equal(sock.closed, true);
  assert.equal(forward.exited, false, "cleanup must not depend on the forward pump returning first");
  const again = life.onReverseBridgeExit("already stopped");
  assert.equal(again.ready, false);
  assert.equal(life.onBridgeClosed().ready, false);
});

test("Kotlin source handles ACTION_STOP before a running-prefix return and finally-shuts down the reverse pump", () => {
  const src = readFileSync(join(root, "public/agent/android/LexisVpnService.kt"), "utf8");
  const stopAt = src.indexOf('if (intent?.action == ACTION_STOP)');
  const runningAt = src.indexOf("if (running) return START_STICKY");
  assert.ok(stopAt !== -1 && runningAt !== -1 && stopAt < runningAt, "ACTION_STOP must be checked before the running early return");
  assert.match(src, /finally \{[\s\S]*shutdown\(failReason \?: "packet-bridge reverse disconnected"\)/);
  assert.match(src, /packet-bridge illegal frame length/);
  assert.match(src, /shutdown\("protect failed for packet-bridge socket"\)/);
  const protectAt = src.indexOf("if (!protect(socket))");
  const connectAt = src.indexOf('socket.connect(InetSocketAddress("127.0.0.1", 17891)');
  assert.ok(protectAt !== -1 && connectAt !== -1 && protectAt < connectAt);
});

test("host 2-byte 17891 frame is decoded, pushed into createEngine, and returns TCP echo, UDP echo, and FakeIP DNS answers", async () => {
  // This is a host contract for the existing packet-bridge framing plus the
  // existing TUN engine. It is not a device VpnService, not protect(), and
  // not Android platform support.
  const echo = await new Promise((resolve) => {
    const s = net.createServer((socket) => {
      socket.on("error", () => socket.destroy());
      socket.on("data", (chunk) => socket.write(chunk));
    });
    s.listen(0, "127.0.0.1", () => resolve(s));
  });
  const echoPort = echo.address().port;

  const udpGot = [];
  const udpEcho = dgram.createSocket("udp4");
  await new Promise((resolve) => udpEcho.bind(0, "127.0.0.1", resolve));
  const udpPort = udpEcho.address().port;
  udpEcho.on("message", (msg, rinfo) => {
    udpGot.push(Buffer.from(msg));
    udpEcho.send(Buffer.concat([Buffer.from("echo:"), msg]), rinfo.port, rinfo.address);
  });

  const fakeIp = createFakeIp();
  const dnsDials = [];
  const replies = [];
  const bridge = net.createServer((socket) => {
    const dec = createIpcDecoder();
    const engine = createEngine({
      dialTcp: (host, p) => {
        assert.equal(host, "9.9.9.9");
        assert.equal(p, echoPort);
        return new Promise((resolve, reject) => {
          const c = net.connect(echoPort, "127.0.0.1", () => resolve(c));
          c.once("error", reject);
        });
      },
      dialUdp: async (host, p) => {
        dnsDials.push(`${host}:${p}`);
        assert.equal(host, "9.9.9.9");
        assert.equal(p, udpPort);
        const socketUdp = dgram.createSocket("udp4");
        const original = socketUdp.send.bind(socketUdp);
        socketUdp.send = (data, _port, _host, cb) => original(data, udpPort, "127.0.0.1", cb);
        return socketUdp;
      },
      emit: (packet) => {
        try { socket.write(framePacket(packet)); } catch { /* closed */ }
      },
      fakeIp,
      rtoMs: 5000,
    });
    socket.on("data", (chunk) => {
      for (const packet of dec.push(chunk)) void engine.push(packet);
    });
    socket.on("close", () => engine.close());
    socket.on("error", () => engine.close());
  });
  const bridgePort = await new Promise((resolve) => bridge.listen(0, "127.0.0.1", () => resolve(bridge.address().port)));

  const client = net.connect(bridgePort, "127.0.0.1");
  await new Promise((resolve, reject) => { client.once("connect", resolve); client.once("error", reject); });
  const clientDec = createIpcDecoder();
  client.on("data", (chunk) => {
    for (const packet of clientDec.push(chunk)) replies.push(Buffer.from(packet));
  });

  // Split-frame coverage: the TCP SYN frame is delivered in two writes so the
  // decoder must reassemble across chunks before engine.push.
  const clientSeq = 9000;
  const syn = buildTcpPacket({ src: "10.7.0.2", dst: "9.9.9.9", sport: 12345, dport: echoPort, seq: clientSeq, ack: 0, flags: SYN, window: 65535 });
  const synFrame = framePacket(syn);
  client.write(synFrame.subarray(0, 3));
  await sleep(20);
  client.write(synFrame.subarray(3));

  let synAck = null;
  assert.ok(await waitFor(() => {
    for (const packet of replies) {
      const ip = parseIpv4(packet);
      const tcp = ip && parseTcp(ip.payload);
      if (tcp && (tcp.flags & SYN) && (tcp.flags & ACK) && ip.src === "9.9.9.9") {
        synAck = { ip, tcp };
        return true;
      }
    }
    return false;
  }), "engine must emit a SYN-ACK back through the 2-byte frame");
  assert.equal(synAck.tcp.sport, echoPort);
  assert.equal(synAck.ip.dst, "10.7.0.2");

  const ackSeq = (clientSeq + 1) >>> 0;
  const ackNo = (synAck.tcp.seq + 1) >>> 0;
  client.write(framePacket(buildTcpPacket({
    src: "10.7.0.2", dst: "9.9.9.9", sport: 12345, dport: echoPort,
    seq: ackSeq, ack: ackNo, flags: ACK | PSH, payload: Buffer.from("ping"), window: 65535,
  })));
  assert.ok(await waitFor(() => replies.some((packet) => {
    const ip = parseIpv4(packet);
    const tcp = ip && parseTcp(ip.payload);
    return tcp && tcp.data?.toString() === "ping" && ip.src === "9.9.9.9";
  })), "engine must return the TCP echo payload through the framed bridge");

  client.write(framePacket(buildUdpPacket({
    src: "10.7.0.2", dst: "9.9.9.9", sport: 47001, dport: udpPort, payload: Buffer.from("hello-udp"),
  })));
  assert.ok(await waitFor(() => udpGot.some((m) => m.toString() === "hello-udp")), "UDP payload must reach a real datagram socket via createEngine");
  assert.ok(await waitFor(() => replies.some((packet) => {
    const ip = parseIpv4(packet);
    const udp = ip && parseUdp(ip.payload);
    return ip?.src === "9.9.9.9" && udp?.sport === udpPort && udp.data?.toString() === "echo:hello-udp";
  })), "engine must emit the UDP echo back through the 2-byte frame");

  const query = buildDnsQuery("example.com", 1);
  const dnsBefore = dnsDials.length;
  client.write(framePacket(buildUdpPacket({
    src: "10.7.0.2", dst: "1.1.1.1", sport: 53001, dport: 53, payload: query,
  })));
  let answer = null;
  assert.ok(await waitFor(() => {
    for (const packet of replies) {
      const ip = parseIpv4(packet);
      const udp = ip && parseUdp(ip.payload);
      if (ip?.src === "1.1.1.1" && udp?.sport === 53) {
        answer = udp.data;
        return true;
      }
    }
    return false;
  }), "FakeIP DNS answer must come back through the framed bridge");
  assert.ok(answer.readUInt16BE(6) >= 1, "DNS answer must contain at least one A record");
  const fromPacket = `${answer[answer.length - 4]}.${answer[answer.length - 3]}.${answer[answer.length - 2]}.${answer[answer.length - 1]}`;
  assert.equal(fakeIp.lookup(fromPacket), "example.com");
  assert.equal(dnsDials.length, dnsBefore, "FakeIP A queries must not dialUdp");

  client.end();
  await new Promise((resolve) => client.once("close", resolve));
  await new Promise((resolve) => bridge.close(resolve));
  await new Promise((resolve) => echo.close(resolve));
  await new Promise((resolve) => udpEcho.close(resolve));
});
