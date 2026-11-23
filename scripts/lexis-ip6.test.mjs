/**
 * Official S3 tests: parseIpv6 / serialize / v6 pseudo-header checksum,
 * flowKeyOf C13, MSS, malformed reason codes, v4 byte freeze.
 * Kernel samples are a read-only extract of an existing authorized P-verify pcap.
 * They are not synthesized oracles and S0 was not rerun.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { buildTcpPacket, buildUdpPacket, flowKeyOf, parseIpv4 } from "../public/agent/lexis-tun.mjs";
import {
  IP6_EXT_MAX_BYTES,
  IP6_EXT_MAX_HEADERS,
  IP6_NX_AH,
  IP6_NX_DEST,
  IP6_NX_ESP,
  IP6_NX_HOP,
  IP6_NX_ICMPV6,
  IP6_NX_TCP,
  IP6_NX_UDP,
  PROXY_TUN_MTU_MIN,
  buildTcpPacket6,
  buildUdpPacket6,
  inetChecksum,
  ipv6PseudoHeader,
  parseIpv6,
  partialChecksumMatches,
  serializeIpv6,
  tcpMssFromMtu,
  udpChecksumValue,
  validateProxyTunMtu,
} from "../public/agent/lexis-ip6.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(here, "fixtures/s3-kernel-ipv6.bin");
const MANIFEST = JSON.parse(readFileSync(join(here, "fixtures/s3-kernel-ipv6.json"), "utf8"));
const RST = 0x04;
const ACK = 0x10;
const SYN = 0x02;

function loadKernelDatagrams(path) {
  const buf = readFileSync(path);
  assert.equal(buf.subarray(0, 4).toString(), "S3K1");
  const count = buf.readUInt32BE(4);
  const out = [];
  let off = 8;
  for (let i = 0; i < count; i += 1) {
    const len = buf.readUInt16BE(off);
    off += 2;
    out.push(Buffer.from(buf.subarray(off, off + len)));
    off += len;
  }
  return out;
}

/** Independent of product parseIpv6: version/class/flow, ext walk, upper proto, checksum. */
function bypassInspect(packet) {
  const buf = Buffer.from(packet);
  if (buf.length < 40 || buf[0] >> 4 !== 6) return { ok: false, reason: "not_ipv6" };
  const payloadLength = buf.readUInt16BE(4);
  if (buf.length < 40 + payloadLength) return { ok: false, reason: "truncated" };
  const src = buf.subarray(8, 24);
  const dst = buf.subarray(24, 40);
  let next = buf[6];
  let offset = 40;
  let headers = 0;
  let extBytes = 0;
  while ([0, 43, 44, 60, 135].includes(next)) {
    headers += 1;
    const len = next === 44 ? 8 : (buf[offset + 1] + 1) * 8;
    extBytes += len;
    next = buf[offset];
    offset += len;
  }
  const upper = buf.subarray(offset, 40 + payloadLength);
  const sumAt = next === 6 ? 16 : next === 17 ? 6 : next === 58 ? 2 : -1;
  let stored = null;
  let computed = null;
  if (sumAt >= 0 && upper.length >= sumAt + 2) {
    stored = upper.readUInt16BE(sumAt);
    const body = Buffer.from(upper);
    body.writeUInt16BE(0, sumAt);
    const pseudo = Buffer.alloc(40);
    src.copy(pseudo, 0);
    dst.copy(pseudo, 16);
    pseudo.writeUInt32BE(body.length, 32);
    pseudo[39] = next;
    computed = inetChecksum([pseudo, body]);
  }
  return { ok: true, next, headers, extBytes, stored, computed, payloadLength };
}

const V4_GOLDEN = [
  { kind: "udp", hex: "450000210000000040116ec30a070001010101019c400035000d138368656c6c6f", key: "17:168230913:40000:16843009:53" },
  { kind: "udp", hex: "4500001c000000004011aa17c0a8000208080808303901bb0008fd2f", key: "17:3232235522:12345:134744072:443" },
  { kind: "udp", hex: "450000210000000040117cca7f0000017f0000010001ffff000dfbcc0001020304", key: "17:2130706433:1:2130706433:65535" },
  { kind: "tcp", hex: "4500002c00000000400666ca0a0000010a00000203e8005000000001000000006002ffff7feb0000020405b4", key: "6:167772161:1000:167772162:80" },
  { kind: "tcp", hex: "4500002b00000000400620aaac100101ac10010207d001bb0000006300000064501803e883090000616263", key: "6:2886729985:2000:2886729986:443" },
  { kind: "tcp", hex: "450000280000000040065cb308080404090909099c410016ffffffff800000005010ffff755f0000", key: "6:134743044:40001:151587081:22" },
];

test("kernel corpus manifest is a read-only P-verify extract, not a synthesized oracle", () => {
  assert.equal(MANIFEST.not_s0_rerun, true);
  assert.equal(MANIFEST.not_synthesized_oracle, true);
  assert.equal(MANIFEST.source_sha256, "4d14d94787332f569922702ccc2ed66f427593375ecc5590ff0ba6aac6d7a8fa");
  assert.match(MANIFEST.source_path, /P\/verify\/run1\/v2-base-tun-D\.pcap$/);
  assert.ok(MANIFEST.count >= 1000);
});

test("kernel-generated IPv6 datagrams parse+serialize byte-identical and checksums match (≥1000)", () => {
  const dgrams = loadKernelDatagrams(FIXTURE);
  assert.ok(dgrams.length >= 1000, `corpus too small: ${dgrams.length}`);
  const reasons = new Map();
  let ok = 0;
  let complete = 0;
  let partial = 0;
  let bypassAgree = 0;
  for (const d of dgrams) {
    // Offloaded TCP/UDP in this pcap store a Linux CHECKSUM_PARTIAL (~pseudo), not a completed field.
    const parsed = parseIpv6(d, { verifyChecksum: false });
    const bypass = bypassInspect(d);
    if (!parsed.ok) {
      reasons.set(parsed.reason, (reasons.get(parsed.reason) || 0) + 1);
      continue;
    }
    const back = serializeIpv6(parsed);
    assert.equal(back.compare(d), 0, "serialize must match the 40+payloadLength kernel datagram");
    ok += 1;
    const storedOff = parsed.upperProtocol === 6 ? 16 : parsed.upperProtocol === 17 ? 6 : 2;
    const stored = parsed.payload.length >= storedOff + 2 ? parsed.payload.readUInt16BE(storedOff) : null;
    if (stored != null && parsed.checksum && parsed.checksum.ok) {
      complete += 1;
      assert.equal(stored, parsed.checksum.computed);
    } else if (stored != null && partialChecksumMatches(stored, parsed.srcRaw, parsed.dstRaw, parsed.upperProtocol, parsed.payload.length)) {
      partial += 1;
    } else {
      reasons.set("checksum_unclassified", (reasons.get("checksum_unclassified") || 0) + 1);
    }
    if (bypass.ok && bypass.stored === stored && bypass.next === parsed.upperProtocol) bypassAgree += 1;
  }
  assert.equal(ok, dgrams.length, `every kernel datagram must parse: failed ${JSON.stringify(Object.fromEntries(reasons))}`);
  assert.equal(complete + partial, dgrams.length, `checksums must all be kernel-complete or kernel-partial, not invented: complete=${complete} partial=${partial} leftover=${JSON.stringify(Object.fromEntries(reasons))}`);
  assert.ok(complete + partial >= 1000);
  assert.equal(bypassAgree, dgrams.length, "independent bypass must agree on proto/stored for every corpus packet");
  console.log(`S3 kernel corpus: n=${dgrams.length} serialize_ok=${ok} checksum_complete=${complete} checksum_partial_linux=${partial} bypass_agree=${bypassAgree}`);
});

test("v4 build/parse/flowKey bytes stay frozen against isolated-pre goldens", () => {
  const udp = [
    buildUdpPacket({ src: "10.7.0.1", dst: "1.1.1.1", sport: 40000, dport: 53, payload: Buffer.from("hello") }),
    buildUdpPacket({ src: "192.168.0.2", dst: "8.8.8.8", sport: 12345, dport: 443, payload: Buffer.alloc(0) }),
    buildUdpPacket({ src: "127.0.0.1", dst: "127.0.0.1", sport: 1, dport: 65535, payload: Buffer.from([0, 1, 2, 3, 4]) }),
  ];
  const tcp = [
    buildTcpPacket({ src: "10.0.0.1", dst: "10.0.0.2", sport: 1000, dport: 80, seq: 1, ack: 0, flags: SYN, payload: Buffer.alloc(0), mss: 1460 }),
    buildTcpPacket({ src: "172.16.1.1", dst: "172.16.1.2", sport: 2000, dport: 443, seq: 99, ack: 100, flags: ACK | 0x08, payload: Buffer.from("abc"), window: 1000 }),
    buildTcpPacket({ src: "8.8.4.4", dst: "9.9.9.9", sport: 40001, dport: 22, seq: 0xffffffff, ack: 0x80000000, flags: ACK, payload: Buffer.alloc(0) }),
  ];
  const got = [...udp.map((p) => ({ kind: "udp", p })), ...tcp.map((p) => ({ kind: "tcp", p }))];
  assert.equal(got.length, V4_GOLDEN.length);
  for (let i = 0; i < V4_GOLDEN.length; i += 1) {
    assert.equal(got[i].kind, V4_GOLDEN[i].kind);
    assert.equal(got[i].p.toString("hex"), V4_GOLDEN[i].hex);
    assert.equal(flowKeyOf(got[i].p), V4_GOLDEN[i].key);
    const ip = parseIpv4(got[i].p);
    assert.ok(ip);
    assert.equal(ip.proto, got[i].kind === "udp" ? 17 : 6);
  }
});

test("malformed IPv6 packets all have a reason code (negative cases)", () => {
  const cases = [];
  cases.push(["truncated", Buffer.from([0x60, 0, 0])]);
  cases.push(["not_ipv6", Buffer.from([0x45, 0, 0, 0])]);
  const short = Buffer.alloc(40);
  short[0] = 0x60;
  short.writeUInt16BE(8, 4);
  cases.push(["truncated", short]);
  const esp = Buffer.alloc(40);
  esp[0] = 0x60;
  esp[6] = IP6_NX_ESP;
  cases.push(["esp", esp]);
  const ah = Buffer.alloc(40);
  ah[0] = 0x60;
  ah[6] = IP6_NX_AH;
  cases.push(["ah", ah]);
  const unk = Buffer.alloc(40);
  unk[0] = 0x60;
  unk[6] = 99;
  cases.push(["unknown_next", unk]);
  const zeroUdp = buildUdpPacket6({ src: "2001:db8::1", dst: "2001:db8::2", sport: 1, dport: 2, payload: Buffer.from("z") });
  zeroUdp[zeroUdp.length - Buffer.from("z").length - 2] = 0;
  zeroUdp[zeroUdp.length - Buffer.from("z").length - 1] = 0;
  cases.push(["udp_checksum_zero", zeroUdp]);
  const badUdp = buildUdpPacket6({ src: "2001:db8::1", dst: "2001:db8::2", sport: 9, dport: 10, payload: Buffer.from("zz") });
  badUdp[badUdp.length - 1] ^= 0xff;
  cases.push(["udp_checksum_bad", badUdp]);
  const tcpBad = buildTcpPacket6({ src: "2001:db8::1", dst: "2001:db8::2", sport: 1, dport: 80, seq: 1, ack: 0, flags: SYN });
  tcpBad[tcpBad.length - 2] ^= 0xff;
  cases.push(["tcp_checksum_bad", tcpBad]);
  const hop = Buffer.alloc(8);
  hop[0] = IP6_NX_HOP;
  hop[1] = 0;
  let chain = Buffer.from([0x60, 0, 0, 0, 0, 0, IP6_NX_HOP, 64, ...Buffer.alloc(32)]);
  // 9 hop-by-hop headers (empty options) ending at 59
  const hdrs = [];
  for (let i = 0; i < 9; i += 1) {
    const h = Buffer.alloc(8);
    h[0] = i === 8 ? 59 : IP6_NX_HOP;
    h[1] = 0;
    hdrs.push(h);
  }
  const many = Buffer.concat([Buffer.alloc(40), ...hdrs]);
  many[0] = 0x60;
  many[6] = IP6_NX_HOP;
  many[7] = 64;
  many.writeUInt16BE(hdrs.reduce((n, h) => n + h.length, 0), 4);
  cases.push(["header_too_many", many]);
  const fat = Buffer.alloc(8 + 512);
  fat[0] = 59;
  fat[1] = (512 + 8) / 8 - 1;
  const fatPkt = Buffer.concat([Buffer.alloc(40), fat]);
  fatPkt[0] = 0x60;
  fatPkt[6] = IP6_DEST();
  fatPkt[7] = 64;
  fatPkt.writeUInt16BE(fat.length, 4);
  cases.push(["ext_too_long", fatPkt]);

  const seen = new Set();
  for (const [want, pkt] of cases) {
    const got = parseIpv6(pkt);
    assert.equal(got.ok, false, `${want} should fail`);
    assert.equal(typeof got.reason, "string");
    assert.ok(got.reason.length > 0);
    assert.equal(got.reason, want, `expected ${want}, got ${got.reason}`);
    seen.add(got.reason);
  }
  assert.ok(seen.size >= 8);
});

function IP6_DEST() { return IP6_NX_DEST; }

test("UDP checksum 0 is written as 0xffff; received v6 UDP checksum 0 is dropped", () => {
  const src = "2001:db8::10";
  const dst = "2001:db8::20";
  let found = null;
  for (let n = 0; n < 65536 && !found; n += 1) {
    const payload = Buffer.alloc(2);
    payload.writeUInt16BE(n, 0);
    const udp = Buffer.alloc(10);
    udp.writeUInt16BE(1, 0);
    udp.writeUInt16BE(2, 2);
    udp.writeUInt16BE(10, 4);
    const srcRaw = Buffer.from("20010db8000000000000000000000010", "hex");
    const dstRaw = Buffer.from("20010db8000000000000000000000020", "hex");
    payload.copy(udp, 8);
    const raw = (inetChecksum([ipv6PseudoHeader(srcRaw, dstRaw, 10, IP6_NX_UDP), udp]));
    if (raw === 0) found = payload;
  }
  assert.ok(found, "should find a payload whose raw UDP checksum is 0");
  const pkt = buildUdpPacket6({ src, dst, sport: 1, dport: 2, payload: found });
  const parsed = parseIpv6(pkt);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.checksum.stored, 0xffff);
  assert.equal(parsed.checksum.computed, 0xffff);
  const zeroed = Buffer.from(pkt);
  zeroed.writeUInt16BE(0, parsed.upperOffset + 6);
  const dropped = parseIpv6(zeroed);
  assert.equal(dropped.ok, false);
  assert.equal(dropped.reason, "udp_checksum_zero");
});

test("extension-header limits default to 8 headers / 512 bytes", () => {
  assert.equal(IP6_EXT_MAX_HEADERS, 8);
  assert.equal(IP6_EXT_MAX_BYTES, 512);
  const src = readFileSync(new URL("../src/lib/lexis/profile.ts", import.meta.url), "utf8");
  assert.match(src, /ip6ExtMaxHeaders: 8/);
  assert.match(src, /ip6ExtMaxBytes: 512/);
  assert.match(src, /ip6ExtMaxHeaders: clampNum\(raw\?\.ip6ExtMaxHeaders, 0, 8/);
  assert.match(src, /ip6ExtMaxBytes: clampNum\(raw\?\.ip6ExtMaxBytes, 0, 512/);
});

test("flowKeyOf C13: IPv6 5-tuples are distinct and v4 keys stay unchanged", () => {
  const a = buildUdpPacket6({ src: "2001:db8::1", dst: "2001:db8::2", sport: 1000, dport: 53, payload: Buffer.from("a") });
  const b = buildUdpPacket6({ src: "2001:db8::1", dst: "2001:db8::2", sport: 1001, dport: 53, payload: Buffer.from("a") });
  const c = buildTcpPacket6({ src: "2001:db8::1", dst: "2001:db8::2", sport: 1000, dport: 53, seq: 1, ack: 0, flags: SYN });
  assert.notEqual(flowKeyOf(a), "other");
  assert.notEqual(flowKeyOf(b), "other");
  assert.notEqual(flowKeyOf(a), flowKeyOf(b));
  assert.notEqual(flowKeyOf(a), flowKeyOf(c));
  assert.match(flowKeyOf(a), /^6:17:/);
  const v4 = buildUdpPacket({ src: "10.7.0.1", dst: "1.1.1.1", sport: 40000, dport: 53, payload: Buffer.from("hello") });
  assert.equal(flowKeyOf(v4), "17:168230913:40000:16843009:53");
});

test("MSS is mtu-40 for v4 and mtu-60 for v6; proxy mode requires mtu ≥ 1280", () => {
  assert.equal(tcpMssFromMtu(1500, 4), 1460);
  assert.equal(tcpMssFromMtu(1500, 6), 1440);
  assert.equal(tcpMssFromMtu(1280, 6), 1220);
  assert.equal(PROXY_TUN_MTU_MIN, 1280);
  assert.equal(validateProxyTunMtu(1500, "proxy").ok, true);
  assert.equal(validateProxyTunMtu(1280, "proxy").ok, true);
  assert.equal(validateProxyTunMtu(1279, "proxy").ok, false);
  assert.equal(validateProxyTunMtu(1279, "proxy").reason, "proxy_mtu_lt_1280");
  assert.equal(validateProxyTunMtu(576, "legacy").ok, true);
  assert.equal(validateProxyTunMtu(576, "legacy").required, false);
});

test("S3 can construct a v6 TCP RST (byte evidence); this is not tun emission and not S6", () => {
  const pkt = buildTcpPacket6({
    src: "fd12:3456:789a:ffff::1",
    dst: "fd12:3456:789a::2",
    sport: 443,
    dport: 50000,
    seq: 1,
    ack: 2,
    flags: RST | ACK,
  });
  const parsed = parseIpv6(pkt);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.upperProtocol, IP6_NX_TCP);
  assert.equal(parsed.payload[13] & RST, RST);
  assert.equal(serializeIpv6(parsed).compare(pkt), 0);
  // Host-constructed bytes ≠ system tun actually sent. Emission remains S2#13 × S6.
});
