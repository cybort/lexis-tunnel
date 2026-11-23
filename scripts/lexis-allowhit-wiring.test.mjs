/**
 * S1 wiring acceptance: real product call path for allowHit / assessTarget / decide.
 *
 * - Does not export or wrap allowHit (still unexported). assessTarget is the
 *   already-exported product entry that calls allowHit before isBlockedAddress.
 * - Host / pure-function cidrContains vectors are not treated as product proof.
 * - v4 cases are compared line-by-line to a frozen pre-S1 allowHit oracle
 *   (source: s1-ipv6-20261115-1902/baseline/product-pre/public/agent/lexis-agent.mjs
 *   sha256 474e2e34eb3361d82ef717ca0e551e18879f0d63ce2bb5804de6efd084b416cf).
 * - v6 CIDR hit/miss and %scope rejection are proven only on destinations that
 *   isBlockedAddress would reject, so ok:true cannot be a public-IP bypass of allowHit.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { assessTarget, decide, isBlockedAddress } from "../public/agent/lexis-agent.mjs";

const PORT = 443;
const BLOCKED = "目标地址被拦截";

function allowCfg(...items) {
  return { egress: { allow: items } };
}

function emptyCfg() {
  return { egress: { allow: [] } };
}

// --- frozen pre-S1 v4 oracle (do not use as the product under test) ---
function histIp4(ip) {
  return ip.split(".").reduce((acc, part) => ((acc << 8) | Number(part)) >>> 0, 0);
}
function histIsIp(value) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(value);
}
function histCidrContains(cidr, ip) {
  const [base, bitsRaw] = cidr.split("/");
  if (!histIsIp(base) || !histIsIp(ip)) return false;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (histIp4(base) & mask) === (histIp4(ip) & mask);
}
function histIpv4Parts(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((part) => Number(part));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}
function histAllowHit(config, host, port) {
  const name = String(host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  const list = Array.isArray(config.egress?.allow) ? config.egress.allow : [];
  for (const raw of list) {
    const item = String(raw || "").trim().toLowerCase();
    if (!item) continue;
    if (item.includes("/")) {
      const base = item.split("/")[0];
      if (histIpv4Parts(base) && histIpv4Parts(name) && histCidrContains(item, name)) return true;
      continue;
    }
    const bracket = item.match(/^\[(.+)\]:(\d+)$/);
    if (bracket) {
      if (bracket[1] === name && Number(bracket[2]) === Number(port)) return true;
      continue;
    }
    const colon = item.lastIndexOf(":");
    if (colon > 0 && item.indexOf(":") === colon && /^\d+$/.test(item.slice(colon + 1))) {
      if (item.slice(0, colon) === name && Number(item.slice(colon + 1)) === Number(port)) return true;
      continue;
    }
    if (item === name) return true;
  }
  return false;
}

async function expectAllowHitGate(config, host, port, expectHit, label) {
  assert.equal(isBlockedAddress(host), true, `${label}: destination must be blocked so allowHit is the only ok path`);
  const noAllow = await assessTarget(emptyCfg(), host, port);
  assert.equal(noAllow.ok, false, `${label}: empty allow must not pass a blocked address`);
  assert.equal(noAllow.reason, BLOCKED, `${label}: empty allow reason`);
  const got = await assessTarget(config, host, port);
  if (expectHit) {
    assert.equal(got.ok, true, `${label}: expected allowHit via assessTarget`);
    assert.equal(got.port, port);
  } else {
    assert.equal(got.ok, false, `${label}: expected allowHit miss via assessTarget`);
    assert.equal(got.reason, BLOCKED, `${label}: miss reason`);
  }
  return got;
}

const v4Rows = [
  // [allow items], host, port, note
  [["10.0.0.0/8"], "10.1.2.3", PORT, "10/8 hit"],
  [["10.0.0.0/8"], "10.255.255.255", PORT, "10/8 high hit"],
  [["10.0.0.0/8"], "10.0.0.0", PORT, "10/8 network addr hit"],
  [["10.0.0.0/8"], "192.168.1.1", PORT, "10/8 vs 192.168 miss"],
  [["10.0.0.0/8"], "127.0.0.1", PORT, "10/8 vs loopback miss"],
  [["10.0.0.0/8"], "172.16.0.1", PORT, "10/8 vs 172.16 miss"],
  [["192.168.0.0/16"], "192.168.1.1", PORT, "192.168/16 hit"],
  [["192.168.0.0/16"], "192.168.255.255", PORT, "192.168/16 high hit"],
  [["192.168.0.0/16"], "10.1.2.3", PORT, "192.168/16 vs 10 miss"],
  [["192.168.0.0/16"], "192.169.0.1", PORT, "192.168/16 adjacent — skip if not blocked"],
  [["172.16.0.0/12"], "172.16.0.1", PORT, "172.16/12 low hit"],
  [["172.16.0.0/12"], "172.31.255.255", PORT, "172.16/12 high hit"],
  [["172.16.0.0/12"], "172.15.255.255", PORT, "172.16/12 below — skip if not blocked"],
  [["172.16.0.0/12"], "10.0.0.1", PORT, "172.16/12 vs 10 miss"],
  [["127.0.0.0/8"], "127.0.0.1", PORT, "loopback hit"],
  [["127.0.0.0/8"], "10.0.0.1", PORT, "loopback vs 10 miss"],
  [["169.254.0.0/16"], "169.254.1.1", PORT, "link-local v4 hit"],
  [["169.254.0.0/16"], "10.0.0.1", PORT, "link-local v4 vs 10 miss"],
  [["100.64.0.0/10"], "100.64.0.1", PORT, "CGNAT hit"],
  [["100.64.0.0/10"], "100.127.255.255", PORT, "CGNAT high hit"],
  [["100.64.0.0/10"], "10.0.0.1", PORT, "CGNAT vs 10 miss"],
  [["192.0.2.0/24"], "192.0.2.1", PORT, "TEST-NET-1 hit"],
  [["192.0.2.0/24"], "192.0.2.255", PORT, "TEST-NET-1 high hit"],
  [["192.0.2.0/24"], "10.0.0.1", PORT, "TEST-NET-1 vs 10 miss"],
  [["198.51.100.0/24"], "198.51.100.10", PORT, "TEST-NET-2 hit"],
  [["198.51.100.0/24"], "10.0.0.1", PORT, "TEST-NET-2 vs 10 miss"],
  [["203.0.113.0/24"], "203.0.113.9", PORT, "TEST-NET-3 hit"],
  [["203.0.113.0/24"], "10.0.0.1", PORT, "TEST-NET-3 vs 10 miss"],
  [["198.18.0.0/15"], "198.18.0.1", PORT, "benchmark hit"],
  [["198.18.0.0/15"], "198.19.255.255", PORT, "benchmark high hit"],
  [["198.18.0.0/15"], "10.0.0.1", PORT, "benchmark vs 10 miss"],
  [["0.0.0.0/0"], "10.1.2.3", PORT, "default /0 hits private"],
  [["0.0.0.0/0"], "192.168.0.1", PORT, "default /0 hits 192.168"],
  [["0.0.0.0/8"], "0.0.0.0", PORT, "this-network hit"],
  [["0.0.0.0/8"], "10.0.0.1", PORT, "this-network vs 10 miss"],
  [["10.0.0.0/8/extra"], "10.1.2.3", PORT, "historical split first two fields"],
  [["10.0.0.0/33"], "10.1.2.3", PORT, "bits>32 miss"],
  [["10.0.0.0/"], "10.1.2.3", PORT, "empty bits → Number('')=0 → /0 in hist cidrContains"],
  [["10.0.0.0 /8"], "10.1.2.3", PORT, "internal space after trim-of-item still not isIp"],
  [[" 10.0.0.0/8 "], "10.1.2.3", PORT, "allow entry trim"],
  [["10.0.0.0/8"], " 10.1.2.3 ", PORT, "host trim"],
  [["10.0.0.0/8"], "10.1.2.3", 80, "port ignored for CIDR"],
  [["999.0.0.0/8"], "10.1.2.3", PORT, "loose isIp but ipv4Parts(base) rejects 999"],
  [[], "10.1.2.3", PORT, "empty list miss"],
  [["10.1.2.3"], "10.1.2.3", PORT, "exact host allow"],
  [["10.1.2.3"], "10.1.2.4", PORT, "exact host miss"],
  [["10.1.2.3:443"], "10.1.2.3", 443, "host:port hit"],
  [["10.1.2.3:443"], "10.1.2.3", 80, "host:port wrong port miss"],
  [["192.168.0.0/16", "10.0.0.0/8"], "10.9.9.9", PORT, "later CIDR in list hits"],
  [["10.0.0.0/8", "192.168.0.0/16"], "192.168.0.2", PORT, "second CIDR hits"],
  [["10.1.2.3/32"], "10.1.2.3", PORT, "/32 exact"],
  [["10.1.2.3/32"], "10.1.2.4", PORT, "/32 miss"],
  [["10.0.0.0/8"], "10.1.2", PORT, "short dest — skip if assessTarget invalid port/host; host is ok, may be blocked"],
  [["224.0.0.0/4"], "224.0.0.1", PORT, "multicast hit"],
  [["240.0.0.0/4"], "240.0.0.1", PORT, "reserved hit"],
  [["192.0.0.0/24"], "192.0.0.1", PORT, "192.0.0/24 hit"],
  [["10.0.0.0/8"], "::ffff:10.1.2.3", PORT, "v4 CIDR must not auto-match IPv4-mapped v6"],
];

test("product assessTarget/allowHit: v4 line-by-line matches frozen pre-S1 allowHit on blocked destinations", async () => {
  let compared = 0;
  let skipped = 0;
  for (const [items, host, port, note] of v4Rows) {
    const config = allowCfg(...items);
    const hist = histAllowHit(config, host, port);
    const blocked = isBlockedAddress(host);
    const assessed = await assessTarget(config, host, port);
    const literal = /^\d{1,3}(\.\d{1,3}){3}$/.test(String(host).trim()) || String(host).includes(":");
    if (!literal) {
      // assessTarget sends non-literal hosts to DNS after allowHit miss; not IP-path proof.
      skipped += 1;
      continue;
    }
    if (!blocked) {
      // Public / unblocked destinations are not allowHit proof; skip comparison of ok=true.
      skipped += 1;
      continue;
    }
    compared += 1;
    if (hist) {
      assert.equal(assessed.ok, true, `v4 ${note}: hist allowHit true but assessTarget ok=${assessed.ok} reason=${assessed.reason}`);
    } else {
      assert.equal(assessed.ok, false, `v4 ${note}: hist allowHit false but assessTarget ok=${assessed.ok}`);
      if (!assessed.ok) {
        // invalid host/port uses a different reason; 999-like blocked hosts use BLOCKED
        const name = String(host || "").trim();
        const nport = Number(port);
        if (!name || !Number.isInteger(nport) || nport < 1 || nport > 65535) {
          assert.equal(assessed.reason, "目标无效", `v4 ${note}`);
        } else {
          assert.equal(assessed.reason, BLOCKED, `v4 ${note}`);
        }
      }
    }
    // empty allow on a blocked dest must fail (proves ok:true came from allowHit, not blockPrivate)
    if (hist) {
      const bare = await assessTarget(emptyCfg(), host, port);
      assert.equal(bare.ok, false, `v4 ${note}: empty allow must still block`);
    }
  }
  assert.ok(compared >= 40, `expected a dense v4 matrix, got compared=${compared} skipped=${skipped}`);
});

const v6HitMiss = [
  { allow: ["2001:db8::/32"], host: "2001:db8::10", hit: true, note: "doc prefix /32 hit" },
  { allow: ["2001:db8::/32"], host: "2001:db8:0:0:0:0:0:10", hit: true, note: "expanded form still hits /32" },
  { allow: ["2001:db8:0::/48"], host: "2001:db8:1::10", hit: false, note: "same 2001:db8 documentation block, /48 miss" },
  { allow: ["2001:db8::/32"], host: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", hit: true, note: "/32 high hit" },
  { allow: ["2001:db8:1::/47"], host: "2001:db8:1::1", hit: true, note: "/47 first half hit" },
  { allow: ["2001:db8:1::/47"], host: "2001:db8:0::1", hit: true, note: "/47 covers 2001:db8:0:: and :1:: (bit 48 free)" },
  { allow: ["2001:db8:1::/47"], host: "2001:db8:2::1", hit: false, note: "/47 second half miss (covers 0 and 1 only if base is 0; base 1 → 1 only?)" },
  { allow: ["2001:db8::/32"], host: "fe80::1", hit: false, note: "doc /32 vs link-local miss" },
  { allow: ["fe80::/10"], host: "fe80::1", hit: true, note: "link-local /10 hit" },
  { allow: ["fe80::/10"], host: "fe80:ffff::1", hit: true, note: "link-local /10 mid hit" },
  { allow: ["fe80::/10"], host: "2001:db8::1", hit: false, note: "link-local /10 vs doc miss" },
  { allow: ["fc00::/7"], host: "fd12:3456:789a::1", hit: true, note: "ULA /7 hit" },
  { allow: ["fc00::/7"], host: "fc00::1", hit: true, note: "ULA /7 fc hit" },
  { allow: ["fc00::/7"], host: "2001:db8::1", hit: false, note: "ULA /7 vs doc miss" },
  { allow: ["::1/128"], host: "::1", hit: true, note: "loopback /128 hit" },
  { allow: ["::1/128"], host: "::", hit: false, note: "loopback /128 vs unspecified miss" },
  { allow: ["::/128"], host: "::", hit: true, note: "unspecified /128 hit" },
  { allow: ["2001:db8::/32"], host: "2001:db8::1%eth0", hit: false, note: "%scope dest vs CIDR miss" },
  { allow: ["2001:db8::1%eth0/32"], host: "2001:db8::1", hit: false, note: "%scope CIDR vs dest miss" },
  { allow: ["2001:db8::1%eth0/32"], host: "2001:db8::1%eth0", hit: false, note: "%scope CIDR and dest miss" },
  { allow: ["fe80::1%wlan0/10"], host: "fe80::1", hit: false, note: "%scope CIDR vs link-local miss" },
  { allow: ["2001:db8::/32"], host: "[2001:db8::10]", hit: true, note: "bracketed dest hit" },
  { allow: ["[2001:db8::]/32"], host: "2001:db8::10", hit: true, note: "bracketed CIDR base hit" },
  { allow: ["[2001:db8::/32]"], host: "2001:db8::10", hit: false, note: "slash-inside-brackets is not the accepted [addr]/prefix form; miss (not a public API change)" },
  { allow: ["10.0.0.0/8"], host: "2001:db8::10", hit: false, note: "v4 CIDR must not hit v6" },
  { allow: ["2001:db8::/32"], host: "10.1.2.3", hit: false, note: "v6 CIDR must not hit v4" },
  { allow: ["::ffff:10.0.0.0/104"], host: "::ffff:10.1.2.3", hit: true, note: "IPv4-mapped treated as v6 and matched by v6 CIDR" },
  { allow: ["10.0.0.0/8"], host: "::ffff:10.1.2.3", hit: false, note: "IPv4-mapped must not auto-match v4 CIDR" },
  { allow: ["2001:db8::10"], host: "2001:db8::10", hit: true, note: "exact v6 host allow (non-CIDR branch)" },
  { allow: ["[2001:db8::10]:443"], host: "2001:db8::10", port: 443, hit: true, note: "bracketed host:port hit" },
  { allow: ["[2001:db8::10]:443"], host: "2001:db8::10", port: 80, hit: false, note: "bracketed host:port wrong port" },
];

test("product assessTarget/allowHit: v6 CIDR hit and miss, and %scope rejection", async () => {
  let hits = 0;
  let misses = 0;
  for (const row of v6HitMiss) {
    const port = row.port ?? PORT;
    const cfg = allowCfg(...row.allow);
    await expectAllowHitGate(cfg, row.host, port, row.hit, row.note);
    if (row.hit) hits += 1;
    else misses += 1;
  }
  assert.ok(hits >= 8 && misses >= 8, `need both hit and miss coverage, hits=${hits} misses=${misses}`);
});

test("product assessTarget/allowHit: %scope never opens a blocked dest via CIDR", async () => {
  const dests = ["2001:db8::1%eth0", "fe80::1%wlan0", "fd00::1%lo", "::1%1"];
  const cidrs = ["2001:db8::/32", "fe80::/10", "fc00::/7", "::/0", "2001:db8::1%eth0/128", "fe80::1%wlan0/10"];
  for (const host of dests) {
    for (const cidr of cidrs) {
      await expectAllowHitGate(allowCfg(cidr), host, PORT, false, `%scope ${host} vs ${cidr}`);
    }
  }
});

test("public / unblocked destinations are not used as allowHit proof (control)", async () => {
  assert.equal(isBlockedAddress("8.8.8.8"), false);
  assert.equal(isBlockedAddress("1.1.1.1"), false);
  const open = await assessTarget(emptyCfg(), "8.8.8.8", PORT);
  assert.equal(open.ok, true, "public v4 is allowed without allowHit; this must not be counted as wiring proof");
});

test("product decide() IP-CIDR/GEOIP wiring: v6 hit/miss, v4 unchanged, %scope reject", () => {
  const config = {
    processDefault: "proxy",
    extras: [
      "geoip:lab 2001:db8::/32",
      "geoip:lab 10.0.0.0/8",
      "geoip:scoped fe80::1%eth0/64",
    ].join("\n"),
    rules: [
      { type: "GEOIP", value: "lab", action: "direct" },
      { type: "GEOIP", value: "scoped", action: "reject" },
      { type: "IP-CIDR", value: "fe80::/10", action: "bypass" },
      { type: "IP-CIDR", value: "192.168.0.0/16", action: "reject" },
      { type: "IP-CIDR", value: "2001:db8:1::/47", action: "bypass" },
    ],
  };
  const q = (ip) => ({ host: ip, ip, port: "443", network: "tcp" });

  const v6GeoHit = decide(config, q("2001:db8::10"));
  assert.equal(v6GeoHit.action, "direct");
  assert.match(String(v6GeoHit.reason), /GEOIP/);

  const v6GeoMiss = decide(config, q("2001:db9::10"));
  assert.equal(v6GeoMiss.action, "proxy", "adjacent prefix must not hit lab GEOIP");
  assert.equal(v6GeoMiss.reason, "默认");

  const v4Geo = decide(config, q("10.1.2.3"));
  assert.equal(v4Geo.action, "direct", "v4 GEOIP 10/8 still hits");
  assert.match(String(v4Geo.reason), /GEOIP/);

  const v4Cidr = decide(config, q("192.168.1.1"));
  assert.equal(v4Cidr.action, "reject", "v4 IP-CIDR 192.168/16 still hits");
  assert.match(String(v4Cidr.reason), /IP-CIDR/);

  const v4Miss = decide(config, q("203.0.113.9"));
  assert.equal(v4Miss.action, "proxy", "TEST-NET-3 not in these rules");

  const scopeGeo = decide(config, q("fe80::1%eth0"));
  assert.notEqual(scopeGeo.action, "reject", "%scope must not hit scoped GEOIP list");
  // link-local CIDR also must not match a %scope dest
  assert.notEqual(scopeGeo.action, "bypass");
  assert.equal(scopeGeo.action, "proxy");

  const v6CidrHit = decide({
    processDefault: "proxy",
    rules: [{ type: "IP-CIDR", value: "2001:db8:1::/47", action: "bypass" }],
  }, q("2001:db8:1::1"));
  assert.equal(v6CidrHit.action, "bypass");
  assert.match(String(v6CidrHit.reason), /IP-CIDR/);

  const v6CidrMiss = decide({
    processDefault: "proxy",
    rules: [{ type: "IP-CIDR", value: "2001:db8:1::/47", action: "bypass" }],
  }, q("2001:db8:2::1"));
  assert.equal(v6CidrMiss.action, "proxy");
});
