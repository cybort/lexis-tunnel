/**
 * S3: IPv6 packet parse / serialize / pseudo-header checksum.
 * Address-string parse stays in lexis-ip.mjs (also named parseIpv6).
 * Does not reassemble fragments or construct ICMPv6 (S4). Does not dispatch createEngine (S6).
 */
import { parseIpv6 as parseIpv6Addr } from "./lexis-ip.mjs";

export const IP6_HEADER_LEN = 40;
export const IP6_EXT_MAX_HEADERS = 8;
export const IP6_EXT_MAX_BYTES = 512;
export const PROXY_TUN_MTU_MIN = 1280;

export const IP6_NX_HOP = 0;
export const IP6_NX_TCP = 6;
export const IP6_NX_UDP = 17;
export const IP6_NX_IPV6 = 41;
export const IP6_NX_ROUTING = 43;
export const IP6_NX_FRAG = 44;
export const IP6_NX_ESP = 50;
export const IP6_NX_AH = 51;
export const IP6_NX_ICMPV6 = 58;
export const IP6_NX_NONE = 59;
export const IP6_NX_DEST = 60;
export const IP6_NX_MH = 135;

const EXT_LEN8 = new Set([IP6_NX_HOP, IP6_NX_ROUTING, IP6_NX_DEST, IP6_NX_MH]);
const EXT_CHAIN = new Set([IP6_NX_HOP, IP6_NX_ROUTING, IP6_NX_FRAG, IP6_NX_DEST, IP6_NX_MH]);
const DROP_NEXT = {
  [IP6_NX_ESP]: "esp",
  [IP6_NX_AH]: "ah",
};

export function inetChecksum(chunks) {
  const buf = Buffer.concat(chunks.map((part) => Buffer.from(part)));
  let sum = 0;
  for (let i = 0; i + 1 < buf.length; i += 2) sum += buf.readUInt16BE(i);
  if (buf.length % 2) sum += buf[buf.length - 1] << 8;
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

export function tcpMssFromMtu(mtu, version) {
  const m = Number(mtu);
  const base = Number.isFinite(m) && m > 0 ? m : 1500;
  const overhead = version === 6 ? 60 : 40;
  return Math.max(88, Math.min(65495, base - overhead));
}

export function proxyTunMtuOk(mtu) {
  return Number(mtu) >= PROXY_TUN_MTU_MIN;
}

export function ip6ExtLimits(tun = {}) {
  const headers = Number(tun.ip6ExtMaxHeaders);
  const bytes = Number(tun.ip6ExtMaxBytes);
  return {
    maxHeaders: Number.isInteger(headers) && headers >= 0 && headers <= IP6_EXT_MAX_HEADERS ? headers : IP6_EXT_MAX_HEADERS,
    maxExtBytes: Number.isInteger(bytes) && bytes >= 0 && bytes <= IP6_EXT_MAX_BYTES ? bytes : IP6_EXT_MAX_BYTES,
  };
}

export function formatIpv6Bytes(buf) {
  const raw = Buffer.from(buf);
  if (raw.length !== 16) return null;
  const parts = [];
  for (let i = 0; i < 16; i += 2) parts.push(raw.readUInt16BE(i).toString(16));
  return parts.join(":");
}

function addrToBytes(addr) {
  if (Buffer.isBuffer(addr) && addr.length === 16) return Buffer.from(addr);
  if (addr instanceof Uint8Array && addr.length === 16) return Buffer.from(addr);
  const expanded = parseIpv6Addr(addr);
  if (!expanded) throw new Error("IPv6 地址无效");
  const out = Buffer.alloc(16);
  const groups = expanded.split(":");
  for (let i = 0; i < 8; i += 1) out.writeUInt16BE(parseInt(groups[i], 16), i * 2);
  return out;
}

function fail(reason, extra = {}) {
  return { ok: false, reason, ...extra };
}

function extHeaderLength(next, packet, offset) {
  if (next === IP6_NX_FRAG) return 8;
  if (EXT_LEN8.has(next)) {
    if (offset + 2 > packet.length) return 0;
    return (packet[offset + 1] + 1) * 8;
  }
  return 0;
}

/**
 * Parse an IPv6 datagram. On success, serializeIpv6(result) is byte-identical to
 * the 40+payloadLength prefix. Malformed packets always carry a reason code.
 */
export function parseIpv6(packet, opts = {}) {
  const buf = Buffer.from(packet || []);
  const verifyChecksum = opts.verifyChecksum !== false;
  const defaults = ip6ExtLimits({ ip6ExtMaxHeaders: opts.maxHeaders, ip6ExtMaxBytes: opts.maxExtBytes });
  const limits = {
    maxHeaders: opts.maxHeaders ?? defaults.maxHeaders,
    maxExtBytes: opts.maxExtBytes ?? defaults.maxExtBytes,
  };
  if (buf.length < 1) return fail("truncated");
  if (buf[0] >> 4 !== 6) return fail(buf[0] >> 4 === 4 ? "not_ipv6" : "not_ipv6");
  if (buf.length < IP6_HEADER_LEN) return fail("truncated");

  const word = buf.readUInt32BE(0);
  const trafficClass = (word >>> 20) & 0xff;
  const flowLabel = word & 0xfffff;
  const payloadLength = buf.readUInt16BE(4);
  const firstNext = buf[6];
  const hopLimit = buf[7];
  const srcRaw = Buffer.from(buf.subarray(8, 24));
  const dstRaw = Buffer.from(buf.subarray(24, 40));
  const total = IP6_HEADER_LEN + payloadLength;
  if (buf.length < total) return fail("truncated", { payloadLength, have: buf.length });
  const datagram = Buffer.from(buf.subarray(0, total));

  let next = firstNext;
  let offset = IP6_HEADER_LEN;
  const extHeaders = [];
  let extBytes = 0;

  while (EXT_CHAIN.has(next)) {
    if (extHeaders.length >= limits.maxHeaders) return fail("header_too_many", { count: extHeaders.length + 1, next });
    const len = extHeaderLength(next, datagram, offset);
    if (len < 8) return fail("ext_truncated", { next, offset });
    if (offset + len > datagram.length) return fail("ext_truncated", { next, offset, len });
    extBytes += len;
    if (extBytes > limits.maxExtBytes) return fail("ext_too_long", { extBytes, maxExtBytes: limits.maxExtBytes });
    const raw = Buffer.from(datagram.subarray(offset, offset + len));
    const header = { type: next, length: len, raw, nextHeader: raw[0] };
    if (next === IP6_NX_FRAG) {
      const word2 = raw.readUInt16BE(2);
      header.offset = word2 >> 3;
      header.more = Boolean(word2 & 1);
      header.id = raw.readUInt32BE(4);
    }
    extHeaders.push(header);
    next = raw[0];
    offset += len;
  }

  if (DROP_NEXT[next]) return fail(DROP_NEXT[next], { next, extHeaders });
  const knownUpper = next === IP6_NX_TCP || next === IP6_NX_UDP || next === IP6_NX_ICMPV6 || next === IP6_NX_NONE;
  if (!knownUpper && !EXT_CHAIN.has(next)) return fail("unknown_next", { next, extHeaders });

  const upper = Buffer.from(datagram.subarray(offset));
  const base = {
    ok: true,
    version: 6,
    trafficClass,
    flowLabel,
    payloadLength,
    nextHeader: firstNext,
    hopLimit,
    src: formatIpv6Bytes(srcRaw),
    dst: formatIpv6Bytes(dstRaw),
    srcRaw,
    dstRaw,
    extHeaders,
    extBytes,
    upperProtocol: next,
    upperOffset: offset,
    payload: upper,
    raw: datagram,
  };

  const lastFrag = extHeaders.length && extHeaders[extHeaders.length - 1].type === IP6_NX_FRAG && extHeaders[extHeaders.length - 1].offset > 0;
  if (lastFrag || next === IP6_NX_NONE) return base;

  if (next === IP6_NX_UDP) {
    if (upper.length < 8) return fail("udp_truncated");
    const udpLen = upper.readUInt16BE(4);
    if (udpLen < 8 || udpLen > upper.length) return fail("udp_truncated", { udpLen, have: upper.length });
    const stored = upper.readUInt16BE(6);
    if (stored === 0) return fail("udp_checksum_zero", { proto: "udp" });
    const computed = upperChecksum(srcRaw, dstRaw, IP6_NX_UDP, upper);
    if (verifyChecksum && !completedChecksumMatches(stored, computed)) return fail("udp_checksum_bad", { stored, computed: finalizeChecksum(computed) });
    base.checksum = { proto: "udp", stored, computed: finalizeChecksum(computed), ok: completedChecksumMatches(stored, computed) };
    base.sport = upper.readUInt16BE(0);
    base.dport = upper.readUInt16BE(2);
    return base;
  }

  if (next === IP6_NX_TCP) {
    if (upper.length < 20) return fail("tcp_truncated");
    const off = (upper[12] >> 4) * 4;
    if (off < 20 || upper.length < off) return fail("tcp_truncated");
    const stored = upper.readUInt16BE(16);
    const computed = upperChecksum(srcRaw, dstRaw, IP6_NX_TCP, upper);
    if (verifyChecksum && !completedChecksumMatches(stored, computed)) return fail("tcp_checksum_bad", { stored, computed: finalizeChecksum(computed) });
    base.checksum = { proto: "tcp", stored, computed: finalizeChecksum(computed), ok: completedChecksumMatches(stored, computed) };
    base.sport = upper.readUInt16BE(0);
    base.dport = upper.readUInt16BE(2);
    return base;
  }

  if (next === IP6_NX_ICMPV6) {
    if (upper.length < 4) return fail("icmpv6_truncated");
    const stored = upper.readUInt16BE(2);
    const computed = upperChecksum(srcRaw, dstRaw, IP6_NX_ICMPV6, upper);
    if (verifyChecksum && !completedChecksumMatches(stored, computed)) return fail("icmpv6_checksum_bad", { stored, computed: finalizeChecksum(computed) });
    base.checksum = { proto: "icmpv6", stored, computed: finalizeChecksum(computed), ok: completedChecksumMatches(stored, computed) };
    base.icmpType = upper[0];
    base.icmpCode = upper[1];
    return base;
  }

  return base;
}

export function ipv6PseudoHeader(srcRaw, dstRaw, upperLength, nextHeader) {
  const pseudo = Buffer.alloc(40);
  Buffer.from(srcRaw).copy(pseudo, 0);
  Buffer.from(dstRaw).copy(pseudo, 16);
  pseudo.writeUInt32BE(upperLength >>> 0, 32);
  pseudo[39] = nextHeader;
  return pseudo;
}

export function upperChecksum(srcRaw, dstRaw, nextHeader, upper) {
  const body = Buffer.from(upper);
  const savedOff = nextHeader === IP6_NX_TCP ? 16 : nextHeader === IP6_NX_UDP ? 6 : 2;
  const saved = body.readUInt16BE(savedOff);
  body.writeUInt16BE(0, savedOff);
  const sum = inetChecksum([ipv6PseudoHeader(srcRaw, dstRaw, body.length, nextHeader), body]);
  body.writeUInt16BE(saved, savedOff);
  return sum;
}

export function finalizeChecksum(sum) {
  return sum === 0 ? 0xffff : sum;
}

export function udpChecksumValue(srcRaw, dstRaw, udp) {
  return finalizeChecksum(upperChecksum(srcRaw, dstRaw, IP6_NX_UDP, udp));
}

/** True when the stored field is a completed checksum (0xffff encodes a ones-complement 0). */
export function completedChecksumMatches(stored, computed) {
  return stored === finalizeChecksum(computed);
}

/** Linux CHECKSUM_PARTIAL on IPv6 TCP/UDP often writes ~pseudo-header only. */
export function partialChecksumMatches(stored, srcRaw, dstRaw, nextHeader, upperLength) {
  const partial = (~inetChecksum([ipv6PseudoHeader(srcRaw, dstRaw, upperLength, nextHeader)])) & 0xffff;
  return stored === partial;
}

export function serializeIpv6(parsed) {
  if (!parsed?.ok || !parsed.raw) throw new Error("serializeIpv6 需要解析成功的结果");
  const src = parsed.srcRaw;
  const dst = parsed.dstRaw;
  const payload = Buffer.from(parsed.payload || []);
  const ext = Buffer.concat((parsed.extHeaders || []).map((h) => Buffer.from(h.raw)));
  const packet = Buffer.alloc(IP6_HEADER_LEN + ext.length + payload.length);
  const word = (6 << 28) | ((parsed.trafficClass & 0xff) << 20) | (parsed.flowLabel & 0xfffff);
  packet.writeUInt32BE(word >>> 0, 0);
  packet.writeUInt16BE(ext.length + payload.length, 4);
  packet[6] = parsed.nextHeader;
  packet[7] = parsed.hopLimit & 0xff;
  src.copy(packet, 8);
  dst.copy(packet, 24);
  ext.copy(packet, 40);
  payload.copy(packet, 40 + ext.length);
  return packet;
}

export function buildIpv6({ src, dst, hopLimit = 64, trafficClass = 0, flowLabel = 0, nextHeader, payload = Buffer.alloc(0), extHeaders = [] }) {
  const srcRaw = addrToBytes(src);
  const dstRaw = addrToBytes(dst);
  const ext = Buffer.concat(extHeaders.map((h) => Buffer.from(h)));
  const body = Buffer.from(payload);
  return serializeIpv6({
    ok: true,
    trafficClass,
    flowLabel,
    nextHeader,
    hopLimit,
    srcRaw,
    dstRaw,
    extHeaders: extHeaders.map((h) => ({ raw: Buffer.from(h) })),
    payload: body,
    raw: Buffer.alloc(1),
  });
}

export function buildTcpPacket6({ src, dst, sport, dport, seq, ack, flags, payload = Buffer.alloc(0), window = 65535, mss = null, hopLimit = 64, trafficClass = 0, flowLabel = 0 }) {
  const srcRaw = addrToBytes(src);
  const dstRaw = addrToBytes(dst);
  const body = Buffer.from(payload);
  const optLen = mss ? 4 : 0;
  const tcp = Buffer.alloc(20 + optLen + body.length);
  tcp.writeUInt16BE(sport, 0);
  tcp.writeUInt16BE(dport, 2);
  tcp.writeUInt32BE(seq >>> 0, 4);
  tcp.writeUInt32BE(ack >>> 0, 8);
  tcp[12] = ((20 + optLen) / 4) << 4;
  tcp[13] = flags;
  tcp.writeUInt16BE(window, 14);
  if (optLen) {
    tcp[20] = 2;
    tcp[21] = 4;
    tcp.writeUInt16BE(Math.max(1, Math.min(65535, mss | 0)), 22);
  }
  body.copy(tcp, 20 + optLen);
  tcp.writeUInt16BE(finalizeChecksum(upperChecksum(srcRaw, dstRaw, IP6_NX_TCP, tcp)), 16);
  return buildIpv6({ src: srcRaw, dst: dstRaw, hopLimit, trafficClass, flowLabel, nextHeader: IP6_NX_TCP, payload: tcp });
}

export function buildUdpPacket6({ src, dst, sport, dport, payload = Buffer.alloc(0), hopLimit = 64, trafficClass = 0, flowLabel = 0 }) {
  const srcRaw = addrToBytes(src);
  const dstRaw = addrToBytes(dst);
  const body = Buffer.from(payload);
  const udp = Buffer.alloc(8 + body.length);
  udp.writeUInt16BE(sport, 0);
  udp.writeUInt16BE(dport, 2);
  udp.writeUInt16BE(udp.length, 4);
  body.copy(udp, 8);
  udp.writeUInt16BE(udpChecksumValue(srcRaw, dstRaw, udp), 6);
  return buildIpv6({ src: srcRaw, dst: dstRaw, hopLimit, trafficClass, flowLabel, nextHeader: IP6_NX_UDP, payload: udp });
}

/** Flow key for C13. Distinct IPv6 5-tuples must not collapse to "other". */
export function ipv6FlowKey(packet) {
  const parsed = parseIpv6(packet, { verifyChecksum: false });
  if (!parsed.ok) {
    if (parsed.reason === "truncated" || parsed.reason === "not_ipv6") return "other";
    const buf = Buffer.from(packet || []);
    if (buf.length >= IP6_HEADER_LEN && buf[0] >> 4 === 6) {
      const src = formatIpv6Bytes(buf.subarray(8, 24));
      const dst = formatIpv6Bytes(buf.subarray(24, 40));
      return `6:${parsed.reason}:${src}:${dst}`;
    }
    return "other";
  }
  if ((parsed.upperProtocol === IP6_NX_TCP || parsed.upperProtocol === IP6_NX_UDP) && Number.isInteger(parsed.sport) && Number.isInteger(parsed.dport)) {
    return `6:${parsed.upperProtocol}:${parsed.src}:${parsed.sport}:${parsed.dst}:${parsed.dport}`;
  }
  return `6:${parsed.upperProtocol}:${parsed.src}:${parsed.dst}`;
}

export function validateProxyTunMtu(mtu, ipv6Mode) {
  if (ipv6Mode !== "proxy") return { ok: true, required: false };
  if (proxyTunMtuOk(mtu)) return { ok: true, required: true, mtu };
  return { ok: false, required: true, mtu, min: PROXY_TUN_MTU_MIN, reason: "proxy_mtu_lt_1280" };
}


/* ---- S4: bounded UDP IPv6 reassembly (RFC 5722/7112), source fragmentation, limited ICMPv6 ----
 * Pure functions / in-memory tables only. This is not createEngine dual-stack wiring (S6)
 * and not real system tun emission.
 */

export const IP6_FRAG_MAX_DATAGRAMS = 32;
export const IP6_FRAG_TOTAL_BYTES = 1048576;
export const IP6_FRAG_TIMEOUT_MS = 5000;
export const ICMP6_RATE_PER_SEC = 50;
export const IP6_MIN_MTU = 1280;
export const IP6_MAX_PAYLOAD = 65535;

export const ICMP6_DEST_UNREACH = 1;
export const ICMP6_CODE_ADMIN = 1;
export const ICMP6_CODE_PORT = 4;
export const ICMP6_PARAM_PROB = 4;
export const ICMP6_ECHO_REQUEST = 128;
export const ICMP6_ECHO_REPLY = 129;
export const ICMP6_MLD_QUERY = 130;
export const ICMP6_MLD_REPORT = 131;
export const ICMP6_MLD_DONE = 132;
export const ICMP6_RS = 133;
export const ICMP6_MLDV2_REPORT = 143;

const MLD_TYPES = new Set([ICMP6_MLD_QUERY, ICMP6_MLD_REPORT, ICMP6_MLD_DONE, ICMP6_MLDV2_REPORT]);

function clampInt(v, min, max, dflt) {
  const n = Number(v);
  return Number.isInteger(n) && n >= min && n <= max ? n : dflt;
}

export function ip6FragLimits(tun = {}) {
  return {
    maxDatagrams: clampInt(tun.ip6FragMaxDatagrams ?? tun.maxDatagrams, 1, IP6_FRAG_MAX_DATAGRAMS, IP6_FRAG_MAX_DATAGRAMS),
    totalBytes: clampInt(tun.ip6FragTotalBytes ?? tun.totalBytes, 1, IP6_FRAG_TOTAL_BYTES, IP6_FRAG_TOTAL_BYTES),
    timeoutMs: clampInt(tun.ip6FragTimeoutMs ?? tun.timeoutMs, 1, IP6_FRAG_TIMEOUT_MS, IP6_FRAG_TIMEOUT_MS),
    icmp6RatePerSec: clampInt(tun.icmp6RatePerSec ?? tun.ratePerSec, 1, ICMP6_RATE_PER_SEC, ICMP6_RATE_PER_SEC),
  };
}

/** Silent-drop kind for tun-side ICMPv6: RS (133) and MLD (130/131/132/143). Not an echo reply. */
export function icmp6SilentDropKind(type) {
  const t = Number(type);
  if (t === ICMP6_RS) return "rs";
  if (MLD_TYPES.has(t)) return "mld";
  return null;
}

export function isIcmp6Echo(type) {
  const t = Number(type);
  return t === ICMP6_ECHO_REQUEST || t === ICMP6_ECHO_REPLY;
}

/**
 * Parse an IPv6 packet that carries a fragment header. Does not require a
 * complete upper-layer datagram (unlike parseIpv6 on a first fragment).
 * S3 parseIpv6 behavior is unchanged.
 */
export function parseIpv6Fragment(packet, opts = {}) {
  const buf = Buffer.from(packet || []);
  const defaults = ip6ExtLimits({ ip6ExtMaxHeaders: opts.maxHeaders, ip6ExtMaxBytes: opts.maxExtBytes });
  const limits = {
    maxHeaders: opts.maxHeaders ?? defaults.maxHeaders,
    maxExtBytes: opts.maxExtBytes ?? defaults.maxExtBytes,
  };
  if (buf.length < IP6_HEADER_LEN) return fail("truncated");
  if (buf[0] >> 4 !== 6) return fail("not_ipv6");
  const payloadLength = buf.readUInt16BE(4);
  const total = IP6_HEADER_LEN + payloadLength;
  if (buf.length < total) return fail("truncated", { payloadLength, have: buf.length });
  const datagram = Buffer.from(buf.subarray(0, total));
  const word = datagram.readUInt32BE(0);
  const firstNext = datagram[6];
  let next = firstNext;
  let offset = IP6_HEADER_LEN;
  const extHeaders = [];
  let extBytes = 0;
  let frag = null;
  let unfragEnd = IP6_HEADER_LEN;
  while (EXT_CHAIN.has(next)) {
    if (extHeaders.length >= limits.maxHeaders) return fail("header_too_many", { count: extHeaders.length + 1, next });
    const len = extHeaderLength(next, datagram, offset);
    if (len < 8) return fail("ext_truncated", { next, offset });
    if (offset + len > datagram.length) return fail("ext_truncated", { next, offset, len });
    extBytes += len;
    if (extBytes > limits.maxExtBytes) return fail("ext_too_long", { extBytes });
    const raw = Buffer.from(datagram.subarray(offset, offset + len));
    const header = { type: next, length: len, raw, nextHeader: raw[0] };
    if (next === IP6_NX_FRAG) {
      const word2 = raw.readUInt16BE(2);
      header.offset = word2 >> 3;
      header.more = Boolean(word2 & 1);
      header.id = raw.readUInt32BE(4);
      frag = header;
      unfragEnd = offset;
      next = raw[0];
      offset += len;
      extHeaders.push(header);
      break;
    }
    extHeaders.push(header);
    next = raw[0];
    offset += len;
  }
  if (!frag) return fail("not_fragment");
  const fragPayload = Buffer.from(datagram.subarray(offset));
  return {
    ok: true,
    version: 6,
    trafficClass: (word >>> 20) & 0xff,
    flowLabel: word & 0xfffff,
    payloadLength,
    hopLimit: datagram[7],
    src: formatIpv6Bytes(datagram.subarray(8, 24)),
    dst: formatIpv6Bytes(datagram.subarray(24, 40)),
    srcRaw: Buffer.from(datagram.subarray(8, 24)),
    dstRaw: Buffer.from(datagram.subarray(24, 40)),
    extHeaders,
    extBytes,
    fragId: frag.id,
    fragOffset: frag.offset,
    fragMore: frag.more,
    nextAfterFrag: frag.nextHeader,
    unfrag: Buffer.from(datagram.subarray(0, unfragEnd)),
    fragHeader: frag,
    fragPayload,
    raw: datagram,
  };
}

/** RFC 7112: first fragment (offset 0) must contain the entire IPv6 header chain plus the upper-layer header. */
export function firstFragmentHeaderChainComplete(fragPayload, nextAfterFrag) {
  let next = nextAfterFrag;
  let offset = 0;
  const payload = Buffer.from(fragPayload || []);
  while (EXT_CHAIN.has(next) && next !== IP6_NX_FRAG) {
    const len = extHeaderLength(next, payload, offset);
    if (len < 8 || offset + len > payload.length) return { ok: false, reason: "header_incomplete" };
    next = payload[offset];
    offset += len;
  }
  if (next === IP6_NX_FRAG) return { ok: false, reason: "header_incomplete" };
  if (DROP_NEXT[next]) return { ok: false, reason: DROP_NEXT[next], next };
  let need = 0;
  if (next === IP6_NX_UDP) need = 8;
  else if (next === IP6_NX_TCP) need = 20;
  else if (next === IP6_NX_ICMPV6) need = 4;
  else if (next === IP6_NX_NONE) need = 0;
  else return { ok: false, reason: "unknown_next", next };
  if (offset + need > payload.length) return { ok: false, reason: "header_incomplete", next };
  return { ok: true, upperProtocol: next, upperOffset: offset };
}

function rangesOverlap(aOff, aEnd, bOff, bEnd) {
  return aOff < bEnd && bOff < aEnd;
}

function reassemblyKey(src, dst, id) {
  return `${src}\n${dst}\n${id >>> 0}`;
}

export function createIpv6Reassembler(opts = {}) {
  const limits = ip6FragLimits(opts);
  const nowFn = typeof opts.now === "function" ? opts.now : () => Date.now();
  const groups = new Map();
  const counts = {
    reassembled: 0,
    overlap: 0,
    header_incomplete: 0,
    tcp_fragment: 0,
    timeout: 0,
    over_datagrams: 0,
    over_bytes: 0,
    incomplete: 0,
    malformed: 0,
  };

  function heldBytes() {
    let n = 0;
    for (const g of groups.values()) n += g.bytes;
    return n;
  }

  function expire(at = nowFn()) {
    const evicted = [];
    for (const [key, g] of groups) {
      if (at - g.createdAt >= limits.timeoutMs) {
        groups.delete(key);
        counts.timeout += 1;
        evicted.push({ key, reason: "timeout", id: g.id, src: g.src, dst: g.dst });
      }
    }
    return evicted;
  }

  function dropGroup(key, reason) {
    const g = groups.get(key);
    if (g) groups.delete(key);
    if (reason && counts[reason] != null) counts[reason] += 1;
    return g;
  }

  function tryComplete(g) {
    const pieces = g.pieces.slice().sort((a, b) => a.off - b.off);
    if (!pieces.length) return null;
    const first = pieces.find((p) => p.off === 0);
    if (!first) return { complete: false };
    if (g.headerComplete === false) return { complete: false, drop: "header_incomplete" };
    let cover = 0;
    let last = null;
    for (const p of pieces) {
      if (p.off > cover) return { complete: false };
      if (p.off < cover) return { complete: false, drop: "overlap" };
      cover = p.end;
      last = p;
    }
    if (!last || last.more) return { complete: false };
    const payload = Buffer.alloc(cover);
    for (const p of pieces) p.payload.copy(payload, p.off);
    const unfrag = Buffer.from(g.unfrag);
    // Rewrite IPv6 Next Header (or last unfrag ext next) and payload length; strip frag header.
    const out = Buffer.alloc(unfrag.length + payload.length);
    unfrag.copy(out, 0);
    payload.copy(out, unfrag.length);
    if (unfrag.length === IP6_HEADER_LEN) {
      out[6] = g.nextAfterFrag;
    } else {
      // last unfragmentable extension's next-header is at unfrag[IP6_HEADER_LEN] only if a single ext;
      // walk unfrag ext chain and patch the header that originally pointed at FRAG.
      let next = out[6];
      let offset = IP6_HEADER_LEN;
      while (EXT_CHAIN.has(next) && offset < unfrag.length) {
        const len = extHeaderLength(next, out, offset);
        if (len < 8) break;
        const nxt = out[offset];
        if (nxt === IP6_NX_FRAG || offset + len >= unfrag.length) {
          out[offset] = g.nextAfterFrag;
          break;
        }
        next = nxt;
        offset += len;
      }
    }
    const payloadLength = out.length - IP6_HEADER_LEN;
    if (payloadLength > IP6_MAX_PAYLOAD) return { complete: false, drop: "over_bytes" };
    out.writeUInt16BE(payloadLength, 4);
    return { complete: true, datagram: out };
  }

  function push(packet) {
    expire();
    const parsed = parseIpv6Fragment(packet, opts);
    if (!parsed.ok) {
      counts.malformed += 1;
      return { ok: false, action: "drop", reason: parsed.reason, counts: { ...counts } };
    }
    if (parsed.nextAfterFrag === IP6_NX_TCP) {
      counts.tcp_fragment += 1;
      const key = reassemblyKey(parsed.src, parsed.dst, parsed.fragId);
      dropGroup(key, null);
      return { ok: false, action: "drop", reason: "tcp_fragment", parsed, counts: { ...counts } };
    }
    const start = parsed.fragOffset * 8;
    const end = start + parsed.fragPayload.length;
    if (parsed.fragMore && parsed.fragPayload.length % 8 !== 0) {
      counts.malformed += 1;
      return { ok: false, action: "drop", reason: "frag_not_aligned", parsed, counts: { ...counts } };
    }
    if (end > IP6_MAX_PAYLOAD) {
      counts.malformed += 1;
      return { ok: false, action: "drop", reason: "frag_too_long", parsed, counts: { ...counts } };
    }

    let headerComplete = null;
    let upperProtocol = parsed.nextAfterFrag;
    if (parsed.fragOffset === 0) {
      const chain = firstFragmentHeaderChainComplete(parsed.fragPayload, parsed.nextAfterFrag);
      if (!chain.ok) {
        const key = reassemblyKey(parsed.src, parsed.dst, parsed.fragId);
        dropGroup(key, chain.reason === "header_incomplete" ? "header_incomplete" : null);
        if (chain.reason === "header_incomplete") counts.header_incomplete += 1;
        else counts.malformed += 1;
        return { ok: false, action: "drop", reason: chain.reason, parsed, counts: { ...counts } };
      }
      headerComplete = true;
      upperProtocol = chain.upperProtocol;
      if (upperProtocol === IP6_NX_TCP) {
        counts.tcp_fragment += 1;
        const key = reassemblyKey(parsed.src, parsed.dst, parsed.fragId);
        dropGroup(key, null);
        return { ok: false, action: "drop", reason: "tcp_fragment", parsed, counts: { ...counts } };
      }
    }

    const key = reassemblyKey(parsed.src, parsed.dst, parsed.fragId);
    let g = groups.get(key);
    const pieceBytes = parsed.fragPayload.length;
    if (!g) {
      if (groups.size >= limits.maxDatagrams) {
        counts.over_datagrams += 1;
        return { ok: false, action: "drop", reason: "over_datagrams", parsed, counts: { ...counts } };
      }
      if (heldBytes() + pieceBytes > limits.totalBytes) {
        counts.over_bytes += 1;
        return { ok: false, action: "drop", reason: "over_bytes", parsed, counts: { ...counts } };
      }
      g = {
        src: parsed.src,
        dst: parsed.dst,
        id: parsed.fragId,
        unfrag: parsed.unfrag,
        nextAfterFrag: parsed.nextAfterFrag,
        hopLimit: parsed.hopLimit,
        pieces: [],
        bytes: 0,
        createdAt: nowFn(),
        headerComplete: headerComplete,
        upperProtocol,
      };
      groups.set(key, g);
    } else if (heldBytes() + pieceBytes > limits.totalBytes) {
      dropGroup(key, "over_bytes");
      return { ok: false, action: "drop", reason: "over_bytes", parsed, counts: { ...counts } };
    }

    if (headerComplete) g.headerComplete = true;
    if (parsed.fragOffset === 0) {
      g.unfrag = parsed.unfrag;
      g.nextAfterFrag = parsed.nextAfterFrag;
    }
    for (const p of g.pieces) {
      if (rangesOverlap(start, end, p.off, p.end)) {
        dropGroup(key, "overlap");
        return { ok: false, action: "drop", reason: "overlap", parsed, counts: { ...counts } };
      }
    }
    g.pieces.push({ off: start, end, more: parsed.fragMore, payload: Buffer.from(parsed.fragPayload) });
    g.bytes += pieceBytes;

    const done = tryComplete(g);
    if (done && done.drop) {
      dropGroup(key, done.drop);
      return { ok: false, action: "drop", reason: done.drop, parsed, counts: { ...counts } };
    }
    if (done && done.complete) {
      groups.delete(key);
      counts.reassembled += 1;
      return { ok: true, action: "reassembled", datagram: done.datagram, parsed, counts: { ...counts } };
    }
    return { ok: true, action: "incomplete", reason: "incomplete", parsed, counts: { ...counts }, held: groups.size, heldBytes: heldBytes() };
  }

  return {
    push,
    expire,
    stats() {
      return { ...counts, held: groups.size, heldBytes: heldBytes(), limits: { ...limits } };
    },
    reset() {
      groups.clear();
      for (const k of Object.keys(counts)) counts[k] = 0;
    },
    held() {
      return groups.size;
    },
    heldBytes,
    limits: { ...limits },
  };
}

let fragIdSeq = 1;
export function nextFragId() {
  fragIdSeq = (fragIdSeq + 1) >>> 0;
  if (fragIdSeq === 0) fragIdSeq = 1;
  return fragIdSeq;
}

/**
 * Source-fragment an IPv6 UDP datagram so each fragment fits `mtu`.
 * The UDP checksum is computed over the whole datagram before splitting.
 * Individual fragment payload (after the 8-byte frag header) is a multiple of 8 except the last.
 * Datagram payload length must be ≤ 65535. This is construction, not tun emission.
 */
export function fragmentUdp6(packet, mtu, opts = {}) {
  const buf = Buffer.from(packet || []);
  const m = Number(mtu);
  if (!Number.isInteger(m) || m < IP6_MIN_MTU) return { ok: false, reason: "mtu_too_small", mtu };
  const parsed = parseIpv6(buf, { verifyChecksum: opts.verifyChecksum === true });
  if (!parsed.ok) return { ok: false, reason: parsed.reason };
  if (parsed.upperProtocol !== IP6_NX_UDP) return { ok: false, reason: "not_udp" };
  if (parsed.extHeaders.some((h) => h.type === IP6_NX_FRAG)) return { ok: false, reason: "already_fragmented" };
  const unfrag = buf.subarray(0, parsed.upperOffset);
  const payload = parsed.payload;
  const maxFrag = m - unfrag.length - 8;
  const aligned = maxFrag - (maxFrag % 8);
  if (aligned < 8) return { ok: false, reason: "mtu_too_small", mtu, aligned };
  if (unfrag.length + payload.length <= m) return { ok: true, fragments: [Buffer.from(buf.subarray(0, IP6_HEADER_LEN + parsed.payloadLength))], fragmented: false };
  if (payload.length > IP6_MAX_PAYLOAD) return { ok: false, reason: "datagram_too_long" };
  const id = opts.id != null ? opts.id >>> 0 : nextFragId();
  const fragments = [];
  let off = 0;
  while (off < payload.length) {
    const remaining = payload.length - off;
    const last = remaining <= aligned;
    const take = last ? remaining : aligned;
    const piece = payload.subarray(off, off + take);
    const body = Buffer.alloc(unfrag.length + 8 + piece.length);
    unfrag.copy(body, 0);
    // patch next-header at the start of the chain or last unfrag ext
    if (unfrag.length === IP6_HEADER_LEN) body[6] = IP6_NX_FRAG;
    else {
      let next = body[6];
      let offset = IP6_HEADER_LEN;
      while (EXT_CHAIN.has(next) && offset < unfrag.length) {
        const len = extHeaderLength(next, body, offset);
        if (len < 8) break;
        const nxt = body[offset];
        if (offset + len >= unfrag.length) {
          body[offset] = IP6_NX_FRAG;
          break;
        }
        next = nxt;
        offset += len;
      }
    }
    const fh = body.subarray(unfrag.length, unfrag.length + 8);
    fh[0] = IP6_NX_UDP;
    fh[1] = 0;
    const offUnits = off / 8;
    if (off % 8 !== 0) return { ok: false, reason: "payload_not_aligned" };
    fh.writeUInt16BE((offUnits << 3) | (last ? 0 : 1), 2);
    fh.writeUInt32BE(id, 4);
    piece.copy(body, unfrag.length + 8);
    body.writeUInt16BE(body.length - IP6_HEADER_LEN, 4);
    fragments.push(body);
    off += take;
  }
  return { ok: true, fragments, fragmented: true, id };
}

function icmp6InvokeCap(invoke, headerLen) {
  const raw = Buffer.from(invoke || []);
  const cap = IP6_MIN_MTU - headerLen;
  return raw.length <= cap ? raw : raw.subarray(0, Math.max(0, cap));
}

/** ICMPv6 type 1 code 1 or 4. Checksum completed. Not an echo. */
export function buildIcmp6DestUnreach({ src, dst, code, invoke, hopLimit = 64, trafficClass = 0, flowLabel = 0 }) {
  if (code !== ICMP6_CODE_ADMIN && code !== ICMP6_CODE_PORT) return { ok: false, reason: "icmp6_code_unsupported", code };
  const srcRaw = addrToBytes(src);
  const dstRaw = addrToBytes(dst);
  if (!srcRaw || !dstRaw) return { ok: false, reason: "addr_invalid" };
  const quoted = icmp6InvokeCap(invoke, IP6_HEADER_LEN + 8);
  const icmp = Buffer.alloc(8 + quoted.length);
  icmp[0] = ICMP6_DEST_UNREACH;
  icmp[1] = code;
  quoted.copy(icmp, 8);
  icmp.writeUInt16BE(0, 2);
  icmp.writeUInt16BE(finalizeChecksum(upperChecksum(srcRaw, dstRaw, IP6_NX_ICMPV6, icmp)), 2);
  const packet = buildIpv6({ src: srcRaw, dst: dstRaw, hopLimit, trafficClass, flowLabel, nextHeader: IP6_NX_ICMPV6, payload: icmp });
  return { ok: true, packet, type: ICMP6_DEST_UNREACH, code };
}

/** ICMPv6 type 4 (parameter problem). */
export function buildIcmp6ParamProblem({ src, dst, pointer = 0, code = 0, invoke, hopLimit = 64, trafficClass = 0, flowLabel = 0 }) {
  const srcRaw = addrToBytes(src);
  const dstRaw = addrToBytes(dst);
  if (!srcRaw || !dstRaw) return { ok: false, reason: "addr_invalid" };
  const quoted = icmp6InvokeCap(invoke, IP6_HEADER_LEN + 8);
  const icmp = Buffer.alloc(8 + quoted.length);
  icmp[0] = ICMP6_PARAM_PROB;
  icmp[1] = code >>> 0;
  icmp.writeUInt32BE(pointer >>> 0, 4);
  icmp.writeUInt16BE(finalizeChecksum(upperChecksum(srcRaw, dstRaw, IP6_NX_ICMPV6, icmp)), 2);
  const packet = buildIpv6({ src: srcRaw, dst: dstRaw, hopLimit, trafficClass, flowLabel, nextHeader: IP6_NX_ICMPV6, payload: icmp });
  return { ok: true, packet, type: ICMP6_PARAM_PROB, code };
}

/** One-second sliding window: at most ratePerSec successful grants. */
export function createIcmp6RateLimiter(opts = {}) {
  const rate = clampInt(opts.ratePerSec, 1, ICMP6_RATE_PER_SEC, ICMP6_RATE_PER_SEC);
  const nowFn = typeof opts.now === "function" ? opts.now : () => Date.now();
  const stamps = [];
  return {
    ratePerSec: rate,
    tryGrant() {
      const now = nowFn();
      while (stamps.length && now - stamps[0] >= 1000) stamps.shift();
      if (stamps.length >= rate) return false;
      stamps.push(now);
      return true;
    },
    used() {
      const now = nowFn();
      while (stamps.length && now - stamps[0] >= 1000) stamps.shift();
      return stamps.length;
    },
    reset() {
      stamps.length = 0;
    },
  };
}
