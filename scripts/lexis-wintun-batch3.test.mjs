import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import dgram from "node:dgram";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import {
  bindEngineEmitToSession,
  createBorrowingWintunSession,
  pumpWintunSessionToEngine,
} from "../public/agent/windows/lexis-wintun-bridge.mjs";
import { createIpcDecoder, framePacket } from "../public/agent/windows/lexis-wintun-ipc.mjs";
import {
  applyWintunRoutePlan,
  planWintunRoutes,
} from "../public/agent/windows/lexis-wintun-route.mjs";
import {
  WINTUN_STATUS,
  invalidWindowsMethodMessage,
  refuseInvalidWindowsMethodScript,
  windowsMethodForwardKind,
} from "../public/agent/windows/lexis-wintun.mjs";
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

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const win = join(root, "public/agent/windows");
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

test("review R3B2-C1: unknown and invalid methods refuse on every helper path and never fall back to portproxy", () => {
  for (const method of ["invalid", "socks", "system", "WINTun", " ", 123]) {
    const kind = windowsMethodForwardKind(method);
    assert.equal(kind.kind, "refuse", String(method));
    assert.equal(kind.execApply, false);
    assert.equal(kind.fallbackToPortproxy, false);
    assert.match(kind.message, /不会回退到 portproxy/);
    assert.doesNotMatch(kind.script, /netsh\s+interface\s+portproxy/i);
    assert.doesNotMatch(kind.script, /add v4tov4/i);
    assert.doesNotMatch(kind.script, /Start-Process/i);
  }
  assert.equal(windowsMethodForwardKind("wintun").kind, "wintun");
  assert.equal(windowsMethodForwardKind("wintun").execApply, false);
  assert.equal(windowsMethodForwardKind("portproxy").kind, "portproxy");
  assert.equal(windowsMethodForwardKind("portproxy").execApply, true);
  assert.equal(windowsMethodForwardKind("windivert").kind, "windivert");
  const script = refuseInvalidWindowsMethodScript(invalidWindowsMethodMessage("socks"));
  assert.match(script, /socks/);
  assert.doesNotMatch(script, /portproxy add|add v4tov4/i);
});

test("review R3B2-S2: pump copies borrowed ring bytes before release and still releases on engine errors", async () => {
  const seen = [];
  const session = createBorrowingWintunSession();
  session.start();
  const packet = buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 47000, dport: 443, seq: 1, ack: 0, flags: SYN, window: 65535 });
  session.inject(packet);
  const engine = {
    push: async (got) => {
      seen.push(Buffer.from(got));
      throw new Error("engine failed after copy");
    },
  };
  await assert.rejects(() => pumpWintunSessionToEngine({ session, engine, context: ctx() }), /engine failed after copy/);
  assert.equal(seen.length, 1);
  assert.deepEqual(seen[0], Buffer.from(packet));
  assert.equal(session.outstandingInbound(), 0);

  const skipped = [];
  session.inject(buildTcpPacket({ src: "10.9.0.2", dst: "203.0.113.8", sport: 2, dport: 443, seq: 1, ack: 0, flags: SYN }));
  const r = await pumpWintunSessionToEngine({
    session,
    engine: { push: async () => { throw new Error("should not push bypass"); } },
    context: ctx(),
    onSkip: (got, pkt) => skipped.push({ disposition: got.disposition, copy: Buffer.from(pkt) }),
  });
  assert.equal(r.pushed, 0);
  assert.equal(r.skipped, 1);
  assert.equal(skipped[0].disposition, "bypass-peer");
  assert.equal(skipped[0].copy[0] >> 4, 4);
});

test("TCP/UDP/DNS interfaces recover after a thrown engine push when the next packet is owned", async () => {
  const session = createBorrowingWintunSession();
  session.start();
  let tcpFails = 1;
  const server = await new Promise((resolve) => {
    const s = net.createServer((socket) => socket.on("error", () => socket.destroy()));
    s.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = server.address().port;
  const engine = createEngine({
    dialTcp: (host, p) => {
      if (tcpFails > 0) {
        tcpFails -= 1;
        return Promise.reject(new Error("tcp dial fail once"));
      }
      assert.equal(host, "9.9.9.9");
      return new Promise((resolve, reject) => {
        const c = net.connect(p, "127.0.0.1", () => resolve(c));
        c.once("error", reject);
      });
    },
    dialUdp: async () => { throw new Error("udp"); },
    emit: bindEngineEmitToSession(session),
    rtoMs: 5000,
  });
  const first = buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 47000, dport: port, seq: 1, ack: 0, flags: SYN, window: 65535 });
  session.inject(first);
  await pumpWintunSessionToEngine({ session, engine, context: ctx() });
  session.inject(buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 47002, dport: port, seq: 2, ack: 0, flags: SYN, window: 65535 }));
  await pumpWintunSessionToEngine({ session, engine, context: ctx() });
  let synAck = 0;
  const end = Date.now() + 2000;
  while (Date.now() < end && synAck < 1) {
    await sleep(5);
    for (const packet of session.takeOutbound()) {
      const ip = parseIpv4(packet);
      const tcp = ip && parseTcp(ip.payload);
      if (tcp && (tcp.flags & SYN) && (tcp.flags & ACK)) synAck += 1;
    }
  }
  assert.ok(synAck >= 1, "TCP recovers with a later SYN after a failed dial");
  engine.close();
  server.close();

  const udpGot = [];
  const udpServer = dgram.createSocket("udp4");
  await new Promise((resolve) => udpServer.bind(0, "127.0.0.1", resolve));
  const udpPort = udpServer.address().port;
  udpServer.on("message", (msg) => udpGot.push(msg.toString()));
  const udpSession = createBorrowingWintunSession();
  udpSession.start();
  let udpFails = 1;
  const udpEngine = createEngine({
    dialTcp: async () => { throw new Error("tcp"); },
    dialUdp: async (host, p) => {
      if (udpFails > 0) {
        udpFails -= 1;
        throw new Error("udp dial fail once");
      }
      const socket = dgram.createSocket("udp4");
      const original = socket.send.bind(socket);
      socket.send = (data, _port, _host, cb) => original(data, p, "127.0.0.1", cb);
      return socket;
    },
    emit: bindEngineEmitToSession(udpSession),
  });
  udpSession.inject(buildUdpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 48001, dport: udpPort, payload: Buffer.from("nope") }));
  await pumpWintunSessionToEngine({ session: udpSession, engine: udpEngine, context: ctx() });
  udpSession.inject(buildUdpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 48002, dport: udpPort, payload: Buffer.from("udp-ok") }));
  await pumpWintunSessionToEngine({ session: udpSession, engine: udpEngine, context: ctx() });
  assert.ok(await waitFor(() => udpGot.includes("udp-ok")));
  udpEngine.close();
  udpServer.close();

  const dnsSession = createBorrowingWintunSession();
  dnsSession.start();
  const fakeIp = createFakeIp();
  let dnsCalls = 0;
  const dnsEngine = createEngine({
    dialTcp: async () => { throw new Error("tcp"); },
    dialUdp: async () => { throw new Error("udp should not be used for FakeIP A"); },
    emit: (packet) => {
      dnsCalls += 1;
      if (dnsCalls === 1) throw new Error("emit fail once");
      bindEngineEmitToSession(dnsSession)(packet);
    },
    fakeIp,
  });
  dnsSession.inject(buildUdpPacket({ src: "10.9.0.2", dst: "1.1.1.1", sport: 53001, dport: 53, payload: buildDnsQuery("example.com", 1) }));
  await assert.rejects(
    () => pumpWintunSessionToEngine({ session: dnsSession, engine: dnsEngine, context: ctx() }),
    /emit fail once/,
  );
  dnsSession.inject(buildUdpPacket({ src: "10.9.0.2", dst: "1.1.1.1", sport: 53002, dport: 53, payload: buildDnsQuery("example.org", 1) }));
  await pumpWintunSessionToEngine({ session: dnsSession, engine: dnsEngine, context: ctx() });
  let answer = null;
  const dend = Date.now() + 2000;
  while (Date.now() < dend && !answer) {
    await sleep(5);
    for (const packet of dnsSession.takeOutbound()) {
      const ip = parseIpv4(packet);
      const udp = ip && parseUdp(ip.payload);
      if (ip?.src === "1.1.1.1" && udp?.sport === 53) answer = udp.data;
    }
  }
  assert.ok(answer, "DNS recovers after a failed emit and still uses FakeIP");
  dnsEngine.close();
});

test("IPC framing matches the existing packet bridge and recovers from a split frame", () => {
  const payload = Buffer.from([0x45, 0, 0, 20]);
  const frame = framePacket(payload);
  assert.equal(frame.readUInt16BE(0), payload.length);
  const dec = createIpcDecoder();
  assert.deepEqual(dec.push(frame.subarray(0, 3)), []);
  const got = dec.push(frame.subarray(3));
  assert.equal(got.length, 1);
  assert.deepEqual(got[0], payload);
  assert.throws(() => createIpcDecoder().push(Buffer.from([0, 0])), /invalid IPC length/);
});

test("route plan/restore is a dry-run command list and execute is refused on this host", () => {
  const plan = planWintunRoutes({
    adapterName: "lexis",
    adapterAddr: "10.7.0.2",
    gateway: "10.7.0.1",
    ifIndex: 12,
    peerAddrs: ["203.0.113.8"],
    originalGateway: "192.168.1.1",
    originalIfIndex: 8,
  });
  assert.ok(plan.take.some((cmd) => /route add 0\.0\.0\.0/.test(cmd)));
  assert.ok(plan.take.some((cmd) => cmd.includes("203.0.113.8")));
  assert.ok(plan.restore.some((cmd) => /route delete 0\.0\.0\.0/.test(cmd)));
  const dry = applyWintunRoutePlan(plan, { execute: false, platform: "linux" });
  assert.equal(dry.dryRun, true);
  assert.equal(dry.applied, false);
  const forced = applyWintunRoutePlan(plan, { execute: true, platform: process.platform });
  assert.equal(forced.applied, false);
  assert.equal(forced.refused, true);
  assert.match(forced.reason, /NOT_IMPLEMENTED/);
});

test("status keeps PID and Authenticode publisher pin as compiled-unverified/not-run; execution is callable default-off, evidence is not-run", () => {
  assert.equal(WINTUN_STATUS.adapterCreateExecution, "CALLABLE_DEFAULT_OFF_NOT_RUN");
  assert.equal(WINTUN_STATUS.routeRewriteExecution, "CALLABLE_DEFAULT_OFF_NOT_RUN");
  assert.equal(WINTUN_STATUS.systemTakeover, "CALLABLE_DEFAULT_OFF_NOT_RUN");
  assert.equal(WINTUN_STATUS.wintunSysSessionEvidence, "NOT_RUN");
  assert.equal(WINTUN_STATUS.adminPrivilegeEvidence, "NOT_RUN");
  assert.equal(WINTUN_STATUS.pidAttribution, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(WINTUN_STATUS.authenticodePublisherPin, "CALLABLE_COMPILED_UNVERIFIED_NOT_RUN");
  assert.equal(WINTUN_STATUS.sessionLifecycleOrchestrator, "IMPLEMENTED");
  assert.equal(WINTUN_STATUS.officialCreateOpenSessionIo, "CALLABLE_DEFAULT_OFF_NOT_RUN");
  assert.equal(WINTUN_STATUS.authenticodeWinVerifyTrust, "CALLABLE_DEFAULT_OFF_NOT_RUN");
});

test("Linux lifecycle unit test and helper host-test talk to a real packet-bridge/engine path", async () => {
  const dir = mkdtempSync(join(tmpdir(), "lexis-wintun-life-"));
  const lifeBin = join(dir, "wintun-lifecycle-test");
  const helper = join(dir, "lexis-wintun-helper");
  try {
    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-o", lifeBin,
      join(win, "wintun-lifecycle-test.c"),
      join(win, "wintun-host-ops.c"),
      join(win, "wintun-session.c"),
      join(win, "wintun-ipc.c"),
      join(win, "wintun-signature.c"),
    ], { stdio: "pipe" });
    const lifeOut = execFileSync(lifeBin, { encoding: "utf8" });
    assert.match(lifeOut, /wintun-lifecycle-test ok/);

    execFileSync("gcc", [
      "-std=c11", "-Wall", "-Werror",
      "-o", helper,
      join(win, "lexis-wintun-helper.c"),
      join(win, "wintun-host-ops.c"),
      join(win, "wintun-session.c"),
      join(win, "wintun-ipc.c"),
      join(win, "wintun-signature.c"),
      join(win, "wintun-verify.c"),
      join(win, "wintun-sha256.c"),
    ], { stdio: "pipe" });
    const verifyOnly = execFileSync(helper, { encoding: "utf8" });
    assert.match(verifyOnly, /not loading a driver, not creating an adapter, not changing routes/);
    assert.doesNotMatch(verifyOnly, /WintunCreateAdapter failed|native cleanup_ran/);

    const server = await new Promise((resolve) => {
      const s = net.createServer((socket) => socket.on("error", () => socket.destroy()));
      s.listen(0, "127.0.0.1", () => resolve(s));
    });
    const port = server.address().port;
    const inbound = [];
    const bridge = net.createServer((socket) => {
      const dec = createIpcDecoder();
      const engine = createEngine({
        dialTcp: (host, p) => {
          assert.equal(host, "9.9.9.9");
          assert.equal(p, port);
          return new Promise((resolve, reject) => {
            const c = net.connect(p, "127.0.0.1", () => resolve(c));
            c.once("error", reject);
          });
        },
        dialUdp: async () => { throw new Error("udp"); },
        emit: (packet) => {
          inbound.push(Buffer.from(packet));
          socket.write(framePacket(packet), () => socket.end());
        },
        rtoMs: 5000,
      });
      socket.on("data", (chunk) => {
        for (const packet of dec.push(chunk)) void engine.push(packet);
      });
      socket.on("close", () => engine.close());
    });
    const bridgePort = await new Promise((resolve) => bridge.listen(0, "127.0.0.1", () => resolve(bridge.address().port)));
    const pkt = buildTcpPacket({ src: "10.9.0.2", dst: "9.9.9.9", sport: 47000, dport: port, seq: 9000, ack: 0, flags: SYN, window: 65535 });
    const inject = join(dir, "inject.bin");
    writeFileSync(inject, pkt);
    const out = await new Promise((resolve, reject) => {
      const child = spawn(helper, ["--host-test", "--bridge", `127.0.0.1:${bridgePort}`, "--inject", inject]);
      let stdout = "";
      let stderr = "";
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("helper host-test timed out"));
      }, 8000);
      child.stdout.on("data", (d) => { stdout += d.toString(); });
      child.stderr.on("data", (d) => { stderr += d.toString(); });
      child.on("error", (err) => { clearTimeout(timer); reject(err); });
      child.on("close", (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
    });
    assert.equal(out.code, 0, out.stderr + out.stdout);
    assert.match(out.stdout, /host-test lifecycle session_up/);
    assert.match(out.stdout, /host-test cleanup_ran=1/);
    assert.match(out.stdout, /adapter_alive=0/);
    assert.doesNotMatch(out.stdout, /Wintun\.sys|official Wintun path ran/i);
    assert.ok(await waitFor(() => inbound.some((packet) => {
      const ip = parseIpv4(packet);
      const tcp = ip && parseTcp(ip.payload);
      return tcp && (tcp.flags & SYN) && (tcp.flags & ACK);
    })));
    server.close();
    bridge.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
