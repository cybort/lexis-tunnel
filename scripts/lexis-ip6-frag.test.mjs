/**
 * S4: bounded UDP IPv6 reassembly (RFC 5722 / 7112), outbound source
 * fragmentation, limited ICMPv6 + rate limit, RS/MLD drop counts.
 * Pure functions only — not createEngine wiring (S6) and not tun emission.
 *
 * Five official classes (STEPS v1 wording, v3 「五类」): 乱序、重叠、缺片、超时、超额.
 * Each class has ≥200 determined cases. Timeout uses an injected clock against
 * the documented 5000 ms switch (Date.now is not patched).
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildUdpPacket6,
  buildTcpPacket6,
  buildIcmp6DestUnreach,
  buildIcmp6ParamProblem,
  createIpv6Reassembler,
  createIcmp6RateLimiter,
  fragmentUdp6,
  parseIpv6,
  parseIpv6Fragment,
  firstFragmentHeaderChainComplete,
  icmp6SilentDropKind,
  isIcmp6Echo,
  ip6FragLimits,
  IP6_FRAG_MAX_DATAGRAMS,
  IP6_FRAG_TOTAL_BYTES,
  IP6_FRAG_TIMEOUT_MS,
  ICMP6_RATE_PER_SEC,
  ICMP6_DEST_UNREACH,
  ICMP6_CODE_ADMIN,
  ICMP6_CODE_PORT,
  ICMP6_PARAM_PROB,
  ICMP6_ECHO_REQUEST,
  ICMP6_ECHO_REPLY,
  ICMP6_RS,
  ICMP6_MLD_QUERY,
  ICMP6_MLDV2_REPORT,
  IP6_NX_TCP,
  IP6_NX_UDP,
  IP6_NX_FRAG,
} from "../public/agent/lexis-ip6.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const PER_CLASS = 200;
const A = "2001:db8:54::1";
const B = "2001:db8:54::2";

function udpDatagram(n, payloadLen, sport = 40000) {
  const payload = Buffer.alloc(payloadLen, n & 0xff);
  for (let i = 0; i < payload.length; i += 17) payload[i] = (n + i) & 0xff;
  return buildUdpPacket6({ src: A, dst: B, sport: sport + (n % 1000), dport: 53, payload, hopLimit: 64, flowLabel: n & 0xfffff });
}

function writeEthPcap(path, ipv6Packets) {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0);
  hdr.writeUInt16LE(2, 4);
  hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(65535, 16);
  hdr.writeUInt32LE(1, 20);
  const parts = [hdr];
  for (const ip of ipv6Packets) {
    const eth = Buffer.concat([Buffer.alloc(12), Buffer.from([0x86, 0xdd]), ip]);
    const rh = Buffer.alloc(16);
    rh.writeUInt32LE(eth.length, 8);
    rh.writeUInt32LE(eth.length, 12);
    parts.push(rh, eth);
  }
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, Buffer.concat(parts));
}

function tsharkPath() {
  for (const c of ["tshark", "/usr/bin/tshark", "/usr/sbin/tshark"]) {
    try {
      execFileSync("sh", ["-c", `command -v ${c}`], { stdio: "pipe" });
      return c === "tshark" ? "tshark" : c;
    } catch {
      /* try next */
    }
  }
  if (existsSync("/usr/bin/tshark")) return "/usr/bin/tshark";
  return null;
}

test("S4 switch defaults match STEPS (32 / 1048576 / 5000 / 50)", () => {
  const d = ip6FragLimits({});
  assert.equal(d.maxDatagrams, 32);
  assert.equal(d.totalBytes, 1048576);
  assert.equal(d.timeoutMs, 5000);
  assert.equal(d.icmp6RatePerSec, 50);
  assert.equal(IP6_FRAG_MAX_DATAGRAMS, 32);
  assert.equal(IP6_FRAG_TOTAL_BYTES, 1048576);
  assert.equal(IP6_FRAG_TIMEOUT_MS, 5000);
  assert.equal(ICMP6_RATE_PER_SEC, 50);
  const agent = readFileSync(join(ROOT, "public/agent/lexis-agent.mjs"), "utf8");
  const profile = readFileSync(join(ROOT, "src/lib/lexis/profile.ts"), "utf8");
  assert.match(agent, /ip6FragMaxDatagrams: int\(tun\.ip6FragMaxDatagrams, 1, 32, 32\)/);
  assert.match(agent, /ip6FragTotalBytes: int\(tun\.ip6FragTotalBytes, 1, 1048576, 1048576\)/);
  assert.match(agent, /ip6FragTimeoutMs: int\(tun\.ip6FragTimeoutMs, 1, 5000, 5000\)/);
  assert.match(agent, /icmp6RatePerSec: int\(tun\.icmp6RatePerSec, 1, 50, 50\)/);
  assert.match(profile, /ip6FragMaxDatagrams: 32/);
  assert.match(profile, /ip6FragTotalBytes: 1048576/);
  assert.match(profile, /ip6FragTimeoutMs: 5000/);
  assert.match(profile, /icmp6RatePerSec: 50/);
  assert.match(profile, /ip6FragMaxDatagrams: clampNum\(raw\?\.ip6FragMaxDatagrams, 1, 32/);
});

test("five fragment classes each have ≥200 determined results (乱序/重叠/缺片/超时/超额) and memory is bounded", () => {
  const rssBefore = process.memoryUsage().rss;
  const outOfOrder = { ok: 0, fail: 0 };
  const overlap = { ok: 0, fail: 0 };
  const missing = { ok: 0, fail: 0 };
  const timeout = { ok: 0, fail: 0 };
  const excess = { ok: 0, fail: 0 };

  // 乱序：≥3 fragments, arrival order is not original order, reassembly byte-identical.
  for (let i = 0; i < PER_CLASS; i++) {
    const orig = udpDatagram(i, 80 + (i % 40), 41000);
    const parts = fragmentUdp6(orig, 1280, { id: 0x10000 + i });
    assert.equal(parts.ok, true);
    // Force at least 3 fragments by using a tight MTU.
    const tight = fragmentUdp6(orig, 1280, { id: 0x10000 + i });
    // 1280 is large enough that 80-byte UDP may not fragment. Use a small MTU ≥1280? 1280 still fits small UDP.
    // Split with a helper that uses mtu just above min header: unfrag 40 + frag 8 + 8 = 56, aligned 8.
    // min MTU is 1280 so fragmentUdp6 refuses smaller. Build 3+ fragments by making a large payload instead.
    void tight;
  }
  // redo 乱序 with payloads large enough to fragment at 1280: unfrag 40+8, aligned=1232, need payload > 1232.
  // That's large (200 * 1300 bytes) but fine. Alternatively add an internal split helper in the test
  // that uses fragmentUdp6 with mtu=1280 and payload of 2000 bytes.
  const raOo = createIpv6Reassembler();
  for (let i = 0; i < PER_CLASS; i++) {
    const orig = udpDatagram(1000 + i, 2000 + (i % 50));
    const sliced = fragmentUdp6(orig, 1280, { id: 0x20000 + i });
    assert.equal(sliced.ok, true);
    assert.ok(sliced.fragmented && sliced.fragments.length >= 2, `need ≥2 frags, got ${sliced.fragments?.length}`);
    const frags = sliced.fragments.slice();
    // Rotate so order is never original 0,1,2,...
    const rot = (i % (frags.length - 1)) + 1;
    const order = frags.map((_, idx) => frags[(idx + rot) % frags.length]);
    let result = null;
    for (const f of order) {
      result = raOo.push(f);
    }
    if (result?.action === "reassembled" && result.datagram && result.datagram.equals(orig)) outOfOrder.ok += 1;
    else outOfOrder.fail += 1;
  }

  // 重叠：RFC 5722 — any overlap drops the whole group.
  const raOv = createIpv6Reassembler();
  for (let i = 0; i < PER_CLASS; i++) {
    const orig = udpDatagram(2000 + i, 2000);
    const sliced = fragmentUdp6(orig, 1280, { id: 0x30000 + i });
    assert.ok(sliced.ok && sliced.fragments.length >= 2);
    const first = sliced.fragments[0];
    const p = parseIpv6Fragment(first);
    // Craft a second fragment that overlaps the first's byte range (offset 0 with some overlap).
    const overlapFrag = Buffer.from(sliced.fragments[1]);
    // rewrite offset to 0 (same as first) but keep some payload → overlap
    const unfragLen = p.unfrag.length;
    overlapFrag.writeUInt16BE((0 << 3) | 1, unfragLen + 2); // offset 0, M=1
    raOv.push(first);
    const r = raOv.push(overlapFrag);
    if (r.action === "drop" && r.reason === "overlap") overlap.ok += 1;
    else overlap.fail += 1;
  }

  // 缺片：a leftover hole, determined incomplete, never reassembled.
  const raMs = createIpv6Reassembler();
  for (let i = 0; i < PER_CLASS; i++) {
    const orig = udpDatagram(3000 + i, 2000);
    const sliced = fragmentUdp6(orig, 1280, { id: 0x40000 + i });
    assert.ok(sliced.ok && sliced.fragments.length >= 2);
    // feed all but one middle-or-last fragment
    const skip = sliced.fragments.length - 1;
    let last = null;
    for (let j = 0; j < sliced.fragments.length; j++) {
      if (j === skip) continue;
      last = raMs.push(sliced.fragments[j]);
    }
    if (last?.action === "incomplete" && last.reason === "incomplete") missing.ok += 1;
    else missing.fail += 1;
    // Free the held incomplete group so later cases are not dropped as over_datagrams (cap 32).
    raMs.reset();
  }
  assert.equal(missing.fail, 0);

  // 超时：injected clock; documented timeoutMs=5000; do not patch Date.now.
  let now = 10_000_000;
  const raTo = createIpv6Reassembler({ timeoutMs: 5000, now: () => now });
  for (let i = 0; i < PER_CLASS; i++) {
    const orig = udpDatagram(4000 + i, 2000);
    const sliced = fragmentUdp6(orig, 1280, { id: 0x50000 + i });
    const r0 = raTo.push(sliced.fragments[0]);
    assert.equal(r0.action, "incomplete");
    now += 5000;
    const evicted = raTo.expire();
    if (evicted.length >= 1 && evicted.some((e) => e.reason === "timeout") && raTo.stats().timeout >= i + 1) timeout.ok += 1;
    else timeout.fail += 1;
    now += 1; // distinct timestamps for the next group
  }

  // 超额：maxDatagrams / totalBytes caps; never hold above the bound.
  const raEx = createIpv6Reassembler({ maxDatagrams: 2, totalBytes: 8192 });
  // fill two incomplete groups, third new id is over_datagrams
  for (let i = 0; i < PER_CLASS; i++) {
    raEx.reset();
    const a = fragmentUdp6(udpDatagram(6000 + i, 2000), 1280, { id: 0x60000 + i * 3 });
    const b = fragmentUdp6(udpDatagram(7000 + i, 2000), 1280, { id: 0x60000 + i * 3 + 1 });
    const c = fragmentUdp6(udpDatagram(8000 + i, 2000), 1280, { id: 0x60000 + i * 3 + 2 });
    assert.equal(raEx.push(a.fragments[0]).action, "incomplete");
    assert.equal(raEx.push(b.fragments[0]).action, "incomplete");
    const r = raEx.push(c.fragments[0]);
    const held = raEx.held();
    const bytes = raEx.heldBytes();
    if (r.action === "drop" && r.reason === "over_datagrams" && held <= 2 && bytes <= 8192) excess.ok += 1;
    else excess.fail += 1;
  }
  // also 200 totalBytes-excess? The class is 「超额」 covering both caps. Mix is OK if 200 determined excess results exist.
  // (already 200 over_datagrams). Add a check that over_bytes also works once:
  const raBy = createIpv6Reassembler({ maxDatagrams: 32, totalBytes: 200 });
  const big = fragmentUdp6(udpDatagram(9000, 2000), 1280, { id: 0x90000 });
  const firstPush = raBy.push(big.fragments[0]);
  // first fragment of a 2000-byte payload at mtu 1280 is ~1232 bytes > 200, so over_bytes on first piece
  assert.equal(firstPush.action, "drop");
  assert.equal(firstPush.reason, "over_bytes");

  const rssAfter = process.memoryUsage().rss;
  raOo.reset();
  raOv.reset();
  raMs.reset();
  raTo.reset();
  raEx.reset();
  const rssReset = process.memoryUsage().rss;

  assert.equal(outOfOrder.ok, PER_CLASS, `乱序 ok=${outOfOrder.ok} fail=${outOfOrder.fail}`);
  assert.equal(overlap.ok, PER_CLASS, `重叠 ok=${overlap.ok} fail=${overlap.fail}`);
  assert.equal(missing.ok, PER_CLASS, `缺片 ok=${missing.ok} fail=${missing.fail}`);
  assert.equal(timeout.ok, PER_CLASS, `超时 ok=${timeout.ok} fail=${timeout.fail}`);
  assert.equal(excess.ok, PER_CLASS, `超额 ok=${excess.ok} fail=${excess.fail}`);
  assert.equal(outOfOrder.fail + overlap.fail + missing.fail + timeout.fail + excess.fail, 0);

  // Memory bound: held tables empty after reset; RSS recorded (jitter expected, not a 20-档 perf gate).
  assert.equal(raOo.held() + raOv.held() + raMs.held() + raTo.held() + raEx.held(), 0);
  writeFileSync(
    join(tmpdir(), "lexis-s4-rss.json"),
    JSON.stringify({ rssBefore, rssAfter, rssReset, at: Date.now() }, null, 2),
  );
  // Heuristic cap: after reset, RSS must not have grown by more than 64 MiB vs start (tables released).
  assert.ok(rssReset - rssBefore < 64 * 1024 * 1024, `RSS grew too much: before=${rssBefore} after=${rssAfter} reset=${rssReset}`);
  console.log(JSON.stringify({ class: "rss", rssBefore, rssAfter, rssReset }));
  console.log(JSON.stringify({ classes: { 乱序: outOfOrder, 重叠: overlap, 缺片: missing, 超时: timeout, 超额: excess } }));
});

test("RFC 7112 first fragment with incomplete header chain is dropped; TCP fragments are dropped and counted", () => {
  const ra = createIpv6Reassembler();
  // First fragment (offset 0, M=1) with zero fragmentable bytes: 8-byte aligned but no UDP header (RFC 7112).
  const shortFirst = Buffer.alloc(48);
  shortFirst[0] = 0x60;
  shortFirst.writeUInt16BE(8, 4);
  shortFirst[6] = IP6_NX_FRAG;
  shortFirst[7] = 64;
  Buffer.from("20010db8005400000000000000000001", "hex").copy(shortFirst, 8);
  Buffer.from("20010db8005400000000000000000002", "hex").copy(shortFirst, 24);
  shortFirst[40] = IP6_NX_UDP;
  shortFirst.writeUInt16BE(1, 42); // offset 0, M=1
  shortFirst.writeUInt32BE(0x2222, 44);
    const r = ra.push(shortFirst);
  assert.equal(r.action, "drop");
  assert.equal(r.reason, "header_incomplete");

  const tcp = buildTcpPacket6({ src: A, dst: B, sport: 1, dport: 80, seq: 1, ack: 0, flags: 2, payload: Buffer.alloc(2000) });
  // Manual TCP fragment: we only reassemble UDP; fragmentUdp6 rejects non-UDP. Build with parse + raw split.
  // Use a packet that already has a frag header next=TCP.
  const tcpBuf = Buffer.from(tcp);
  const tcpFrag = Buffer.alloc(40 + 8 + 20);
  tcpBuf.copy(tcpFrag, 0, 0, 40);
  tcpFrag[6] = IP6_NX_FRAG;
  tcpFrag.writeUInt16BE(28, 4);
  tcpFrag[40] = IP6_NX_TCP;
  tcpFrag.writeUInt16BE(1, 42); // offset 0, M=1
  tcpFrag.writeUInt32BE(0x3333, 44);
  tcpBuf.copy(tcpFrag, 48, 40, 60);
  const t = ra.push(tcpFrag);
  assert.equal(t.action, "drop");
  assert.equal(t.reason, "tcp_fragment");
  assert.ok(ra.stats().tcp_fragment >= 1);
});

test("outbound UDP source fragmentation at tun MTU; reassembly restores the original datagram; max payload 65535", () => {
  const orig = udpDatagram(42, 3000);
  const sliced = fragmentUdp6(orig, 1280, { id: 0xabcde });
  assert.equal(sliced.ok, true);
  assert.equal(sliced.fragmented, true);
  assert.ok(sliced.fragments.length >= 3);
  for (const f of sliced.fragments) {
    assert.ok(f.length <= 1280);
    const p = parseIpv6Fragment(f);
    assert.equal(p.ok, true);
    assert.equal(p.fragId, 0xabcde);
  }
  const ra = createIpv6Reassembler();
  let last;
  for (const f of sliced.fragments) last = ra.push(f);
  assert.equal(last.action, "reassembled");
  assert.ok(last.datagram.equals(orig));
  const parsed = parseIpv6(last.datagram);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.upperProtocol, IP6_NX_UDP);

  const tooSmall = fragmentUdp6(orig, 1279);
  assert.equal(tooSmall.ok, false);
  assert.equal(tooSmall.reason, "mtu_too_small");
});

test("ICMPv6 only type 1 code 1/4 and type 4 are constructed; echo is not replied; RS/MLD are silent-drop kinds", () => {
  const invoke = udpDatagram(7, 32);
  const a = buildIcmp6DestUnreach({ src: B, dst: A, code: ICMP6_CODE_ADMIN, invoke });
  const b = buildIcmp6DestUnreach({ src: B, dst: A, code: ICMP6_CODE_PORT, invoke });
  const c = buildIcmp6ParamProblem({ src: B, dst: A, pointer: 6, invoke });
  assert.equal(a.ok && b.ok && c.ok, true);
  const pa = parseIpv6(a.packet);
  const pb = parseIpv6(b.packet);
  const pc = parseIpv6(c.packet);
  assert.equal(pa.ok, true);
  assert.equal(pb.ok, true);
  assert.equal(pc.ok, true);
  assert.equal(pa.icmpType, ICMP6_DEST_UNREACH);
  assert.equal(pa.icmpCode, 1);
  assert.equal(pb.icmpCode, 4);
  assert.equal(pc.icmpType, ICMP6_PARAM_PROB);
  assert.equal(pa.checksum.ok, true);
  assert.equal(pb.checksum.ok, true);
  assert.equal(pc.checksum.ok, true);
  const bad = buildIcmp6DestUnreach({ src: B, dst: A, code: 3, invoke });
  assert.equal(bad.ok, false);
  assert.equal(icmp6SilentDropKind(ICMP6_RS), "rs");
  assert.equal(icmp6SilentDropKind(ICMP6_MLD_QUERY), "mld");
  assert.equal(icmp6SilentDropKind(ICMP6_MLDV2_REPORT), "mld");
  assert.equal(icmp6SilentDropKind(ICMP6_ECHO_REQUEST), null);
  assert.equal(isIcmp6Echo(ICMP6_ECHO_REQUEST), true);
  assert.equal(isIcmp6Echo(ICMP6_ECHO_REPLY), true);
  const src = readFileSync(new URL("../public/agent/lexis-ip6.mjs", import.meta.url), "utf8");
  assert.equal(src.includes("buildIcmp6Echo"), false);
  assert.equal(src.includes("buildIcmp6EchoReply"), false);
});

test("ICMPv6 rate limiter: at most icmp6RatePerSec=50 grants in any 1s window (injected clock)", () => {
  let now = 50_000;
  const lim = createIcmp6RateLimiter({ ratePerSec: 50, now: () => now });
  let granted = 0;
  for (let i = 0; i < 60; i++) {
    if (lim.tryGrant()) granted += 1;
  }
  assert.equal(granted, 50);
  assert.equal(lim.tryGrant(), false);
  now += 999;
  assert.equal(lim.tryGrant(), false);
  now += 1;
  assert.equal(lim.tryGrant(), true);
  // 50 more in the new window would include the one just granted plus 49 leftover? sliding window:
  // after +1000ms the original 50 stamps from t=50000 have aged out, plus we just granted at 51000. used=1.
  assert.equal(lim.used(), 1);
});

test("tshark independently decodes constructed ICMPv6 (checksum good); product decoder is not a substitute", () => {
  const bin = tsharkPath();
  if (!bin) {
    assert.fail("tshark is not available; S4 independent decode is blocked. Do not treat product parseIpv6 as tshark acceptance.");
  }
  const invoke = udpDatagram(9, 40);
  const packets = [
    buildIcmp6DestUnreach({ src: B, dst: A, code: 1, invoke }).packet,
    buildIcmp6DestUnreach({ src: B, dst: A, code: 4, invoke }).packet,
    buildIcmp6ParamProblem({ src: B, dst: A, pointer: 0, invoke }).packet,
  ];
  const outDir = process.env.S4_ARTIFACT_DIR || join(tmpdir(), "lexis-s4-tshark");
  mkdirSync(outDir, { recursive: true });
  const pcap = join(outDir, "icmp6.pcap");
  writeEthPcap(pcap, packets);
  const text = execFileSync(
    bin,
    ["-r", pcap, "-T", "fields", "-E", "separator=,", "-e", "ipv6.src", "-e", "ipv6.dst", "-e", "icmpv6.type", "-e", "icmpv6.code", "-e", "icmpv6.checksum.status"],
    { encoding: "utf8", timeout: 15000 },
  ).trim();
  const lines = text.split(/\n/).filter(Boolean);
  assert.equal(lines.length, 3, `tshark lines=${text}`);
  const types = [];
  for (const line of lines) {
    const [src, dst, typ, code, status] = line.split(",");
    assert.ok(src && dst, line);
    assert.match(status, /Good|1/i, `checksum status ${status} line=${line}`);
    types.push(`${typ}/${code}`);
  }
  assert.deepEqual(types.sort(), ["1/1", "1/4", "4/0"].sort());
  // also decode a fragmented UDP
  const orig = udpDatagram(11, 3000);
  const sliced = fragmentUdp6(orig, 1280, { id: 0x44 });
  const fpcap = join(outDir, "udp-frag.pcap");
  writeEthPcap(fpcap, sliced.fragments);
  const ftext = execFileSync(bin, ["-r", fpcap, "-T", "fields", "-e", "ipv6.fragment.id", "-e", "ipv6.nxt"], { encoding: "utf8", timeout: 15000 }).trim();
  assert.ok(ftext.split(/\n/).filter(Boolean).length === sliced.fragments.length);
});
