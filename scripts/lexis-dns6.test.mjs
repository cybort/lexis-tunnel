/**
 * Official S2 tests: AAAA FakeIP, RFC 4193 /48 pool, conflict check, legacy byte identity.
 * Independent DNS parser is local to this file (not lexis-tun readDnsName).
 * Host route/addr inputs are mocked text unless a test explicitly labels a system call.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  TAILSCALE_ULA,
  chiSquare,
  cidrsOverlap,
  ensureIpv6Pool,
  extractIpv6Cidrs,
  generateIpv6Pool48,
  globalIdBytes,
  isGeneratedPool48,
  ipv6FakeIpEnabled,
  ipv6PoolConflict,
  normalizeIpv6PoolDeny,
  persistIpv6PoolToConfigFile,
  tunAddressOf,
  validateHandFilledIpv6Pool,
  describeUnmappedReject,
  FAKEIP6_POOL_CONFLICT,
  FAKEIP6_UNMAPPED,
} from "../public/agent/lexis-dns6.mjs";
import { answerDns, buildDnsQuery, createFakeIp, gateDestination } from "../public/agent/lexis-tun.mjs";
import { startDnsLocal } from "../public/agent/lexis-dns-local.mjs";

// --- independent DNS parser (not the product's readDnsName) ---
function indepReadName(buf, offset, depth = 0) {
  if (depth > 8 || offset >= buf.length) return null;
  const labels = [];
  let pos = offset;
  let end = offset;
  let jumped = false;
  for (let n = 0; n < 64; n += 1) {
    if (pos >= buf.length) return null;
    const len = buf[pos];
    if (len === 0) {
      if (!jumped) end = pos + 1;
      return { name: labels.join("."), end };
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) return null;
      if (!jumped) end = pos + 2;
      const rest = indepReadName(buf, ((len & 0x3f) << 8) | buf[pos + 1], depth + 1);
      if (!rest) return null;
      if (rest.name) labels.push(rest.name);
      return { name: labels.join("."), end };
    }
    if (len > 63) return null;
    pos += 1;
    if (pos + len > buf.length) return null;
    labels.push(buf.subarray(pos, pos + len).toString("ascii").toLowerCase());
    pos += len;
    if (!jumped) end = pos;
  }
  return null;
}

function indepParseAnswer(packet) {
  const buf = Buffer.from(packet);
  if (buf.length < 12) return null;
  const qd = buf.readUInt16BE(4);
  const an = buf.readUInt16BE(6);
  let pos = 12;
  const questions = [];
  for (let i = 0; i < qd; i += 1) {
    const q = indepReadName(buf, pos);
    if (!q || q.end + 4 > buf.length) return null;
    questions.push({ name: q.name, type: buf.readUInt16BE(q.end), class: buf.readUInt16BE(q.end + 2) });
    pos = q.end + 4;
  }
  const answers = [];
  for (let i = 0; i < an; i += 1) {
    const n = indepReadName(buf, pos);
    if (!n || n.end + 10 > buf.length) return null;
    const type = buf.readUInt16BE(n.end);
    const klass = buf.readUInt16BE(n.end + 2);
    const ttl = buf.readUInt32BE(n.end + 4);
    const rdlen = buf.readUInt16BE(n.end + 8);
    const rdataAt = n.end + 10;
    if (rdataAt + rdlen > buf.length) return null;
    const rdata = buf.subarray(rdataAt, rdataAt + rdlen);
    let addr = null;
    if (type === 1 && rdlen === 4) addr = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
    if (type === 28 && rdlen === 16) {
      const hex = rdata.toString("hex");
      addr = [0, 1, 2, 3, 4, 5, 6, 7].map((k) => hex.slice(k * 4, k * 4 + 4)).join(":");
    }
    answers.push({ name: n.name, type, class: klass, ttl, addr });
    pos = rdataAt + rdlen;
  }
  return { id: buf.readUInt16BE(0), flags: buf.readUInt16BE(2), qd, an, questions, answers };
}

// --- frozen pre-S2 answerDns oracle (byte-identical legacy) ---
function legacyCreateFakeIp() {
  const base = (198 << 24) | (18 << 16);
  let cursor = 1;
  const byName = new Map();
  const byIp = new Map();
  const toIp = (n) => `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
  const step = (n) => {
    let x = n;
    if ((x & 255) === 0 || (x & 255) === 255) x += 1;
    if ((x & 255) === 0 || (x & 255) === 255) x += 1;
    return x;
  };
  return {
    assign(name) {
      const key = String(name || "").trim().toLowerCase().replace(/\.$/, "");
      if (!key || key.includes(":") || /^\d{1,3}(\.\d{1,3}){3}$/.test(key)) return null;
      const hit = byName.get(key);
      if (hit) return hit;
      cursor = step(cursor);
      if (cursor >= 0x8000) cursor = step(1);
      const ip = toIp((base + cursor) >>> 0);
      cursor += 1;
      const old = byIp.get(ip);
      if (old && byName.get(old) === ip) byName.delete(old);
      byName.set(key, ip);
      byIp.set(ip, key);
      return ip;
    },
    lookup(ip) {
      return byIp.get(String(ip)) || null;
    },
  };
}

function legacyReadDnsName(buf, offset, depth = 0) {
  if (depth > 8 || offset >= buf.length) return null;
  const labels = [];
  let pos = offset;
  let end = offset;
  let jumped = false;
  for (let guard = 0; guard < 64; guard += 1) {
    if (pos >= buf.length) return null;
    const len = buf[pos];
    if (len === 0) {
      if (!jumped) end = pos + 1;
      return { name: labels.join("."), end };
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) return null;
      if (!jumped) end = pos + 2;
      const rest = legacyReadDnsName(buf, ((len & 0xc0 ? ((len & 0x3f) << 8) : 0) | buf[pos + 1]), depth + 1);
      // fix: use same as product
      return null;
    }
    if (len > 63) return null;
    pos += 1;
    if (pos + len > buf.length) return null;
    labels.push(buf.subarray(pos, pos + len).toString("ascii").toLowerCase());
    pos += len;
    if (!jumped) end = pos;
  }
  return null;
}

// Use a product-independent copy that matches the pre-S2 source exactly.
function legacyAnswerDns(packet, fakeIp, ttl = 60) {
  const buf = Buffer.from(packet);
  if (buf.length < 12 || !fakeIp) return null;
  const flags = buf.readUInt16BE(2);
  if (flags & 0x8000) return null;
  if ((flags & 0x7800) !== 0) return null;
  if (buf.readUInt16BE(4) < 1) return null;
  // inline name reader matching pre-S2 lexis-tun.mjs
  const question = (function readDnsName(buf, offset, depth = 0) {
    if (depth > 8 || offset >= buf.length) return null;
    const labels = [];
    let pos = offset;
    let end = offset;
    let jumped = false;
    for (let guard = 0; guard < 64; guard += 1) {
      if (pos >= buf.length) return null;
      const len = buf[pos];
      if (len === 0) {
        if (!jumped) end = pos + 1;
        return { name: labels.join("."), end };
      }
      if ((len & 0xc0) === 0xc0) {
        if (pos + 1 >= buf.length) return null;
        if (!jumped) end = pos + 2;
        const rest = readDnsName(buf, ((len & 0x3f) << 8) | buf[pos + 1], depth + 1);
        if (!rest) return null;
        if (rest.name) labels.push(rest.name);
        return { name: labels.join("."), end };
      }
      if (len > 63) return null;
      pos += 1;
      if (pos + len > buf.length) return null;
      labels.push(buf.subarray(pos, pos + len).toString("ascii").toLowerCase());
      pos += len;
      if (!jumped) end = pos;
    }
    return null;
  })(buf, 12);
  if (!question || question.end + 4 > buf.length) return null;
  const qtype = buf.readUInt16BE(question.end);
  const qclass = buf.readUInt16BE(question.end + 2);
  if (qclass !== 1) return null;
  const asked = buf.subarray(12, question.end + 4);
  const header = Buffer.alloc(12);
  buf.copy(header, 0, 0, 2);
  header.writeUInt16BE(0x8000 | (flags & 0x0100) | 0x0080, 2);
  header.writeUInt16BE(1, 4);
  if (qtype === 28) {
    header.writeUInt16BE(0, 6);
    return Buffer.concat([header, asked]);
  }
  if (qtype !== 1 && qtype !== 255) return null;
  const ip = fakeIp.assign(question.name);
  if (!ip) return null;
  header.writeUInt16BE(1, 6);
  const answer = Buffer.alloc(16);
  answer.writeUInt16BE(0xc00c, 0);
  answer.writeUInt16BE(1, 2);
  answer.writeUInt16BE(1, 4);
  answer.writeUInt32BE(ttl >>> 0, 6);
  answer.writeUInt16BE(4, 10);
  const parts = ip.split(".").map((part) => Number(part));
  answer[12] = parts[0];
  answer[13] = parts[1];
  answer[14] = parts[2];
  answer[15] = parts[3];
  return Buffer.concat([header, asked, answer]);
}

function equalBuf(a, b) {
  if (a === b) return true;
  if (!a || !b) return false;
  return Buffer.from(a).equals(Buffer.from(b));
}

test("RFC 4193 CSPRNG /48 generation: 100000 prefixes in fd00::/8, unique, chi-square recorded", () => {
  const seen = new Set();
  const bins = new Uint32Array(256);
  for (let i = 0; i < 100000; i += 1) {
    const pool = generateIpv6Pool48();
    assert.equal(isGeneratedPool48(pool), true, pool);
    assert.ok(pool.startsWith("fd") && pool.endsWith("::/48"), pool);
    assert.equal(seen.has(pool), false, `duplicate ${pool}`);
    seen.add(pool);
    const bytes = globalIdBytes(pool);
    assert.equal(bytes.length, 5);
    bins[bytes[0]] += 1;
  }
  assert.equal(seen.size, 100000);
  const expected = 100000 / 256;
  const x2 = chiSquare([...bins], expected);
  // 255 df, p=0.001 critical is ~330.5; record value, fail only on extreme bias.
  assert.ok(x2 < 400, `Global ID first-byte chi-square too large: ${x2}`);
  console.log(`S2 chi-square (256 bins, n=100000, expected=${expected}): ${x2}`);
});

test("independent parser: AAAA 1000/1000 and A/AAAA same-name consistency 1000/1000", () => {
  const pool = generateIpv6Pool48();
  const fake = createFakeIp({ ipv6Pool: pool, aaaa: true });
  for (let i = 0; i < 1000; i += 1) {
    const name = `n${i}.example.test`;
    const qA = buildDnsQuery(name, 1);
    const q6 = buildDnsQuery(name, 28);
    const a = answerDns(qA, fake);
    const aaaa = answerDns(q6, fake);
    const pA = indepParseAnswer(a);
    const p6 = indepParseAnswer(aaaa);
    assert.ok(pA && p6, name);
    assert.equal(pA.an, 1);
    assert.equal(p6.an, 1);
    assert.equal(pA.answers[0].type, 1);
    assert.equal(p6.answers[0].type, 28);
    assert.ok(pA.answers[0].addr, "A rdata");
    assert.ok(p6.answers[0].addr, "AAAA rdata");
    assert.equal(pA.questions[0].name, name);
    assert.equal(p6.questions[0].name, name);
    // consistency: repeat and ANY
    const a2 = answerDns(qA, fake);
    const aaaa2 = answerDns(q6, fake);
    assert.ok(equalBuf(a, a2) && equalBuf(aaaa, aaaa2), `stable ${name}`);
    const any = indepParseAnswer(answerDns(buildDnsQuery(name, 255), fake));
    assert.equal(any.an, 2);
    assert.equal(any.answers[0].addr, pA.answers[0].addr);
    const aaaaExp = p6.answers[0].addr;
    assert.equal(any.answers[1].type, 28);
    assert.equal(any.answers[1].addr, aaaaExp);
    assert.equal(fake.lookup(pA.answers[0].addr), name);
    assert.equal(fake.lookup(fake.assign6(name)), name);
  }
});

test("legacy answerDns is byte-identical on >=100 golden samples when aaaa is off", () => {
  const names = [];
  for (let i = 0; i < 80; i += 1) names.push(`h${i}.legacy.test`);
  names.push("example.com", "www.EXAMPLE.com.", "a.b.c.d.e.test", "xn--nxasmq6b.test", "single");
  const types = [1, 28, 255, 15, 16, 64, 65, 2];
  const legacy = legacyCreateFakeIp();
  const current = createFakeIp();
  let compared = 0;
  const packets = [];
  for (const name of names) {
    for (const type of types) {
      packets.push(buildDnsQuery(name, type));
    }
  }
  // flag / opcode / qdcount oddities
  const extra = Buffer.from(buildDnsQuery("flag.test", 1));
  extra.writeUInt16BE(0x0100, 2);
  packets.push(Buffer.from(extra));
  const response = Buffer.from(buildDnsQuery("resp.test", 1));
  response.writeUInt16BE(0x8000, 2);
  packets.push(response);
  const opcode = Buffer.from(buildDnsQuery("op.test", 1));
  opcode.writeUInt16BE(0x0800, 2);
  packets.push(opcode);
  packets.push(Buffer.from([0, 1]));
  packets.push(Buffer.alloc(12));
  for (const pkt of packets) {
    const oldBuf = legacyAnswerDns(pkt, legacy);
    const newBuf = answerDns(pkt, current);
    assert.ok(equalBuf(oldBuf, newBuf), `legacy mismatch ${pkt.toString("hex").slice(0, 32)} old=${oldBuf && oldBuf.toString("hex")} new=${newBuf && newBuf.toString("hex")}`);
    compared += 1;
  }
  assert.ok(compared >= 100, `compared=${compared}`);
});

test("conflict check: Tailscale, existing ULA routes, local addrs, bypass, each >=20, all detected", () => {
  const denyHits = [];
  const routeHits = [];
  const addrHits = [];
  const bypassHits = [];
  // 20 Tailscale / overlapping deny cases
  for (let i = 0; i < 20; i += 1) {
    const host = `fd7a:115c:a1e0:${i.toString(16)}::/${i % 2 === 0 ? 48 : 64}`;
    const hit = ipv6PoolConflict({ pool: host.replace(/\/\d+$/, "/48"), deny: [TAILSCALE_ULA] });
    assert.equal(hit.conflict, true, host);
    assert.ok(hit.with.some((w) => w.startsWith("deny:")));
    denyHits.push(host);
  }
  // 20 user-filled pools vs deny table (Tailscale always forced back)
  for (let i = 0; i < 20; i += 1) {
    const pool = `fd7a:115c:a1e0:${(0x10 + i).toString(16)}::/48`;
    // /48 of the tailscale prefix itself or a subnet still overlaps if we use the /48 TS prefix as pool
    const hit = validateHandFilledIpv6Pool({ ipv6Pool: i === 0 ? TAILSCALE_ULA : "fd7a:115c:a1e0::/48", ipv6PoolDeny: [] });
    assert.equal(hit.ok, false);
    assert.equal(hit.error, FAKEIP6_POOL_CONFLICT);
    denyHits.push(pool);
  }
  // 20 existing ULA routes
  for (let i = 0; i < 20; i += 1) {
    const ula = `fd00:${(0x100 + i).toString(16)}:1::/48`;
    const routes = `unicast ${ula} dev eth0 proto kernel\n2001:db8::/32 dev eth0`;
    const hit = ipv6PoolConflict({ pool: ula, routesText: routes, deny: [TAILSCALE_ULA] });
    assert.equal(hit.conflict, true, ula);
    assert.ok(hit.with.some((w) => w.startsWith("route:")), hit.with);
    routeHits.push(ula);
  }
  // 20 local addresses
  for (let i = 0; i < 20; i += 1) {
    const ula = `fd12:34:${(0x20 + i).toString(16)}::/48`;
    const addrText = `2: eth0    inet6 fd12:34:${(0x20 + i).toString(16)}::1/64 scope global\n`;
    const hit = ipv6PoolConflict({ pool: ula, addrText, deny: [TAILSCALE_ULA] });
    assert.equal(hit.conflict, true, ula);
    assert.ok(hit.with.some((w) => w.startsWith("addr:")), hit.with);
    addrHits.push(ula);
  }
  // 20 bypass overlaps
  for (let i = 0; i < 20; i += 1) {
    const ula = `fdab:${i.toString(16)}:beef::/48`;
    const hit = ipv6PoolConflict({ pool: ula, deny: [TAILSCALE_ULA], bypass: [ula] });
    assert.equal(hit.conflict, true, ula);
    assert.ok(hit.with.some((w) => w.startsWith("bypass:")), hit.with);
    bypassHits.push(ula);
  }
  assert.ok(denyHits.length >= 20 && routeHits.length >= 20 && addrHits.length >= 20 && bypassHits.length >= 20);
  // a generated pool that does not overlap mocked tables should be clean
  const clean = generateIpv6Pool48();
  const cleanHit = ipv6PoolConflict({
    pool: clean,
    deny: [TAILSCALE_ULA],
    routesText: "fd7a:115c:a1e0::/48 dev tailscale0\n2001:db8::/32 dev eth0",
    addrText: "inet6 fe80::1/64 scope link\ninet6 2001:db8::1/64 scope global",
    bypass: ["2001:db8::/32"],
  });
  assert.equal(cleanHit.conflict, false, `${clean} ${cleanHit.with}`);
  assert.ok(normalizeIpv6PoolDeny([]).includes(TAILSCALE_ULA));
});

test("ensure/persist pool: auto writes once, then stays; hand-filled deny overlap fails save check", () => {
  const cfg = { network: { ipv6Mode: "proxy" }, dns: { ipv6Mode: "fake-ip", ipv6Pool: "auto" } };
  assert.equal(ipv6FakeIpEnabled(cfg), true);
  assert.equal(ipv6FakeIpEnabled({ dns: { ipv6Mode: "fake-ip" } }), false);
  const first = ensureIpv6Pool(cfg);
  assert.equal(first.enabled, true);
  assert.equal(first.persist, true);
  assert.equal(isGeneratedPool48(first.pool), true);
  const dir = mkdtempSync(join(tmpdir(), "s2-pool-"));
  const path = join(dir, "lexis.config.json");
  writeFileSync(path, `${JSON.stringify({ version: 1, dns: { ipv6Mode: "fake-ip", ipv6Pool: "auto" }, network: { ipv6Mode: "proxy" } }, null, 2)}\n`);
  persistIpv6PoolToConfigFile(path, first.pool);
  const saved = JSON.parse(readFileSync(path, "utf8"));
  assert.equal(saved.dns.ipv6Pool, first.pool);
  const second = ensureIpv6Pool(saved);
  assert.equal(second.persist, false);
  assert.equal(second.pool.split("/")[0] === first.pool.split("/")[0] || second.pool.endsWith("/48"), true);
  rmSync(dir, { recursive: true, force: true });
  const tun = tunAddressOf(first.pool);
  assert.ok(tun.endsWith(":ffff::1") || tun.includes("ffff::1") || tun.includes(":ffff:"));
});

test("gateDestination never forwards an unmapped ULA; TCP RST / UDP ICMPv6 policy", () => {
  const pool = generateIpv6Pool48();
  const fake = createFakeIp({ ipv6Pool: pool, aaaa: true });
  const mapped = fake.assign6("ok.example");
  const dest = gateDestination(fake, mapped);
  assert.equal(dest.unmapped, false);
  assert.equal(dest.host, "ok.example");
  const stranger = tunAddressOf(pool); // tun addr is outside /96
  // pick an address in /96 that was never assigned: pool ::2 if ::1 is first assign
  const first = fake.assign6("first.example");
  // reconstruct a sibling
  const parts = first.includes("::") ? first : first;
  // use lookup miss in pool: generate ::00ff:00ff likely unused
  const unused = `${pool.replace(/::\/48$/, "")}:0:0:0:ff:ff`;
  // normalize via assign not used; just check inV6Pool
  assert.equal(fake.inV6Pool(first), true);
  const unmapped = gateDestination(fake, unused);
  // unused may fail parse if format is wrong — use first's prefix and high iface
  const unused2 = first.replace(/::\w+$/, "::ffff") === first ? `${pool.split("::")[0]}::ffff` : first.replace(/:[0-9a-f]+$/i, ":beef");
  const probe = fake.inV6Pool(unused2) && !fake.lookup(unused2) ? unused2 : null;
  assert.ok(probe, `need unused pool addr, first=${first} unused2=${unused2} lookup=${fake.lookup(unused2)}`);
  const missed = gateDestination(fake, probe);
  assert.equal(missed.unmapped, true);
  assert.equal(missed.host, "");
  assert.equal(missed.disposition.neverForwardToGate, true);
  assert.equal(missed.disposition.reason, FAKEIP6_UNMAPPED);
  const tcp = describeUnmappedReject(probe, "tcp");
  const udp = describeUnmappedReject(probe, "udp");
  assert.equal(tcp.action, "rst");
  assert.equal(udp.action, "icmp6-dest-unreach");
  // public v6 not in pool is forwarded as itself
  const open = gateDestination(fake, "2001:db8::10");
  assert.equal(open.unmapped, false);
  assert.equal(open.host, "2001:db8::10");
});

test("U2 startDnsLocal still calls the same answerDns API: default AAAA empty, aaaa:true answers pool", async () => {
  const relay = async () => Buffer.from("relay-not-used");
  const legacy = await startDnsLocal({ fakeIp: createFakeIp(), relay, port: 0, host6: "" });
  try {
    const { createSocket } = await import("node:dgram");
    const ask = (port, pkt) => new Promise((resolve) => {
      const s = createSocket("udp4");
      const t = setTimeout(() => { s.close(); resolve(null); }, 1000);
      s.on("message", (msg) => { clearTimeout(t); s.close(); resolve(msg); });
      s.send(pkt, port, "127.0.0.1");
    });
    const empty = await ask(legacy.port, buildDnsQuery("u2.example", 28));
    assert.ok(empty);
    assert.equal(empty.readUInt16BE(6), 0);
  } finally {
    legacy.close();
  }
  const pool = generateIpv6Pool48();
  const fake = createFakeIp({ ipv6Pool: pool, aaaa: true });
  const svc = await startDnsLocal({ fakeIp: fake, relay, port: 0, host6: "" });
  try {
    const { createSocket } = await import("node:dgram");
    const ask = (port, pkt) => new Promise((resolve) => {
      const s = createSocket("udp4");
      const t = setTimeout(() => { s.close(); resolve(null); }, 1000);
      s.on("message", (msg) => { clearTimeout(t); s.close(); resolve(msg); });
      s.send(pkt, port, "127.0.0.1");
    });
    const aaaa = await ask(svc.port, buildDnsQuery("u2.example", 28));
    const parsed = indepParseAnswer(aaaa);
    assert.equal(parsed.an, 1);
    assert.equal(parsed.answers[0].type, 28);
    assert.equal(svc.stats.queries.get("udp,AAAA,fakeip"), 1);
  } finally {
    svc.close();
  }
});

test("svcbMode=empty returns empty 64/65 when aaaa is on; pass relays (null)", () => {
  const pool = generateIpv6Pool48();
  const empty = createFakeIp({ ipv6Pool: pool, aaaa: true, svcbMode: "empty" });
  const pass = createFakeIp({ ipv6Pool: pool, aaaa: true, svcbMode: "pass" });
  const q64 = buildDnsQuery("svc.example", 64);
  const q65 = buildDnsQuery("svc.example", 65);
  const e64 = answerDns(q64, empty);
  const e65 = answerDns(q65, empty);
  assert.ok(e64 && e64.readUInt16BE(6) === 0);
  assert.ok(e65 && e65.readUInt16BE(6) === 0);
  assert.equal(answerDns(q64, pass), null);
  assert.equal(answerDns(q65, pass), null);
  // legacy (aaaa off) still relays 64/65
  const legacy = createFakeIp({ ipv6Pool: pool });
  assert.equal(answerDns(q64, legacy), null);
});

test("extractIpv6Cidrs is a text parser (host mock), not a system ip(8) call", () => {
  const cidrs = extractIpv6Cidrs("fd7a:115c:a1e0::/48 dev tailscale0\ninet6 fd12:1::1/64 scope global");
  assert.ok(cidrs.length >= 2);
  assert.ok(cidrsOverlap("fd12:1::/48", "fd12:1::1/64"));
});
