import assert from "node:assert/strict";
import test from "node:test";
import { buildTcpPacket, buildUdpPacket } from "../public/agent/lexis-tun.mjs";
import {
  classifyWintunPacket,
  createSimulatedWintunAdapter,
} from "../public/agent/windows/lexis-wintun.mjs";

function ctx(overrides = {}) {
  return {
    adapterAddrs: ["10.7.0.2"],
    selfAddrs: ["10.7.0.2"],
    peerAddrs: ["203.0.113.8"],
    linkUp: true,
    decide: ({ dest }) => ({ action: dest.port === 9 ? "reject" : "proxy", reason: "test" }),
    ...overrides,
  };
}

test("IPv4 TCP original destination comes from the packet header, not a redirected local port", () => {
  const packet = buildTcpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 });
  const got = classifyWintunPacket(packet, ctx());
  assert.equal(got.ok, true);
  assert.equal(got.proto, "tcp");
  assert.equal(got.kind, "tcp");
  assert.deepEqual(got.originalDest, { host: "9.9.9.9", port: 443 });
  assert.deepEqual(got.originalSrc, { host: "10.0.0.8", port: 40000 });
  assert.equal(got.disposition, "capture");
  assert.equal(got.action, "proxy");
  assert.equal(got.processIdentity, "absent");
});

test("IPv4 UDP original destination comes from the packet header", () => {
  const packet = buildUdpPacket({ src: "10.0.0.8", dst: "1.1.1.1", sport: 53001, dport: 443, payload: Buffer.from("x") });
  const got = classifyWintunPacket(packet, ctx());
  assert.equal(got.kind, "udp");
  assert.deepEqual(got.originalDest, { host: "1.1.1.1", port: 443 });
  assert.equal(got.disposition, "capture");
});

test("DNS UDP/TCP port 53 uses the same pipeline; destination is the resolver in the header", () => {
  const udp = classifyWintunPacket(
    buildUdpPacket({ src: "10.0.0.8", dst: "1.1.1.1", sport: 53001, dport: 53, payload: Buffer.from("q") }),
    ctx(),
  );
  const tcp = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "8.8.8.8", sport: 53002, dport: 53, seq: 1, ack: 0, flags: 2 }),
    ctx(),
  );
  assert.equal(udp.kind, "dns-udp");
  assert.deepEqual(udp.originalDest, { host: "1.1.1.1", port: 53 });
  assert.equal(udp.disposition, "capture");
  assert.equal(tcp.kind, "dns-tcp");
  assert.deepEqual(tcp.originalDest, { host: "8.8.8.8", port: 53 });
  assert.equal(tcp.disposition, "capture");
});

test("loopback destinations are bypassed and not captured", () => {
  const got = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "127.0.0.1", sport: 40000, dport: 17890, seq: 1, ack: 0, flags: 2 }),
    ctx(),
  );
  assert.equal(got.disposition, "bypass-loopback");
  assert.equal(got.action, "bypass");
  assert.equal(got.originalDest.host, "127.0.0.1");
});

test("more-specific peer and self addresses are bypassed so the outer path is not captured", () => {
  const peer = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "203.0.113.8", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 }),
    ctx(),
  );
  const self = classifyWintunPacket(
    buildUdpPacket({ src: "10.0.0.8", dst: "10.7.0.2", sport: 40001, dport: 1, payload: Buffer.from("x") }),
    ctx(),
  );
  assert.equal(peer.disposition, "bypass-peer");
  assert.equal(peer.action, "bypass");
  assert.equal(self.disposition, "bypass-self");
  assert.equal(self.action, "bypass");
});

test("a packet is not a PID: process identity stays absent even when a pid is supplied in metadata", () => {
  const got = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 }),
    ctx({ packetMeta: { pid: 4242, process: "chrome.exe" } }),
  );
  assert.equal(got.processIdentity, "absent");
  assert.equal(got.action, "proxy");
  assert.notEqual(got.reason, "程序 chrome.exe");
});

test("explicit direct stays direct when the proxy link is down; it is not fail-closed or sent into the tunnel", () => {
  const got = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 }),
    ctx({
      linkUp: false,
      decide: () => ({ action: "direct", reason: "explicit direct" }),
    }),
  );
  assert.equal(got.action, "direct");
  assert.equal(got.disposition, "capture");
  assert.equal(got.onLinkDown, "keep-direct");
  assert.equal(got.failClosed, false);
});

test("proxy flows fail-close on link down and do not fall back to direct", () => {
  const got = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 }),
    ctx({ linkUp: false, decide: () => ({ action: "proxy", reason: "default" }) }),
  );
  assert.equal(got.action, "proxy");
  assert.equal(got.disposition, "fail-close");
  assert.equal(got.onLinkDown, "fail-close");
  assert.equal(got.failClosed, true);
});

test("bypass and reject are not rewritten by proxy fail-close when the link is down", () => {
  const bypass = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "203.0.113.8", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 }),
    ctx({ linkUp: false }),
  );
  const reject = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 40000, dport: 9, seq: 1, ack: 0, flags: 2 }),
    ctx({ linkUp: false, decide: () => ({ action: "reject", reason: "deny" }) }),
  );
  assert.equal(bypass.disposition, "bypass-peer");
  assert.equal(bypass.failClosed, false);
  assert.equal(bypass.onLinkDown, "keep-bypass");
  assert.equal(reject.action, "reject");
  assert.equal(reject.disposition, "reject");
  assert.equal(reject.failClosed, false);
  assert.equal(reject.onLinkDown, "keep-reject");
});

test("IPv6 and non TCP/UDP IPv4 are refused rather than pretended to work; IPv4 private is not auto-bypassed", () => {
  const v6 = Buffer.from([0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
  const icmp = buildUdpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 1, dport: 1, payload: Buffer.alloc(0) });
  icmp[9] = 1; // ICMP
  const lan = classifyWintunPacket(
    buildTcpPacket({ src: "10.0.0.8", dst: "192.168.1.1", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 }),
    ctx(),
  );
  const got6 = classifyWintunPacket(v6, ctx());
  const gotIcmp = classifyWintunPacket(icmp, ctx());
  assert.equal(got6.ok, false);
  assert.equal(got6.disposition, "drop-unsupported");
  assert.equal(got6.proto, "ipv6");
  assert.equal(gotIcmp.ok, false);
  assert.equal(gotIcmp.disposition, "drop-unsupported");
  assert.equal(lan.ok, true);
  assert.equal(lan.disposition, "capture");
  assert.equal(lan.action, "proxy");
});

test("simulated adapter captures traffic, then stop/fail restores and leaves no capture state", async () => {
  const adapter = createSimulatedWintunAdapter({
    name: "lexis",
    context: ctx(),
  });
  assert.equal(adapter.state, "idle");
  adapter.start();
  assert.equal(adapter.state, "ready");
  const cap = adapter.push(buildTcpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 40000, dport: 443, seq: 1, ack: 0, flags: 2 }));
  assert.equal(cap.disposition, "capture");
  assert.equal(adapter.outstanding(), 1);
  adapter.fail("link down");
  assert.equal(adapter.state, "restored");
  assert.equal(adapter.outstanding(), 0);
  assert.equal(adapter.lastReason, "link down");
  const after = adapter.push(buildTcpPacket({ src: "10.0.0.8", dst: "9.9.9.9", sport: 40001, dport: 443, seq: 1, ack: 0, flags: 2 }));
  assert.equal(after.ok, false);
  assert.equal(after.disposition, "refuse");
  adapter.stop();
  assert.equal(adapter.state, "restored");
  assert.equal(adapter.outstanding(), 0);
});
