// @ts-nocheck
/** Shared S1 test vectors. Imported by agent and UI tests. */

function legacyIsIp(value) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(value);
}
function legacyIp4(ip) {
  return ip.split(".").reduce((acc, part) => ((acc << 8) | Number(part)) >>> 0, 0);
}
export function legacyCidrContains(cidr, ip) {
  const [base, bitsRaw] = cidr.split("/");
  if (!legacyIsIp(base) || !legacyIsIp(ip)) return false;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (legacyIp4(base) & mask) === (legacyIp4(ip) & mask);
}
export function legacyIsIpExport(value) {
  return legacyIsIp(value);
}

const v4Addr = [];
const v4Cidr = [];

// Systematic IPv4 CIDR × address grid (16×8 = 128 cidr rows, plus isIp rows).
const nets = [
  ["0.0.0.0", 0],
  ["0.0.0.0", 1],
  ["10.0.0.0", 8],
  ["10.20.0.0", 16],
  ["10.20.30.0", 24],
  ["10.20.30.40", 32],
  ["127.0.0.0", 8],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
  ["192.168.1.0", 24],
  ["198.18.0.0", 15],
  ["255.255.255.255", 32],
  ["1.2.3.4", 32],
  ["8.8.8.0", 24],
  ["100.64.0.0", 10],
  ["169.254.0.0", 16],
];
const samples = [
  "0.0.0.0",
  "0.0.0.1",
  "10.0.0.1",
  "10.20.30.40",
  "10.20.30.41",
  "10.21.0.1",
  "127.0.0.1",
  "172.16.0.1",
  "172.31.255.1",
  "172.32.0.1",
  "192.168.1.1",
  "192.168.2.1",
  "198.18.255.255",
  "198.20.0.1",
  "8.8.8.8",
  "1.2.3.4",
  "255.255.255.255",
  "169.254.1.1",
  "100.64.0.1",
  "11.0.0.1",
];
for (const [base, bits] of nets) {
  const cidr = `${base}/${bits}`;
  for (const ip of samples) {
    v4Cidr.push({ cidr, ip, expect: legacyCidrContains(cidr, ip), kind: "v4-grid" });
  }
}

// Odd but historically accepted IPv4 shapes (isIp regex, no 0-255 check).
const odd = ["999.1.2.3", "256.0.0.1", "0.0.0.256", "01.2.3.4", "1.2.3.4"];
for (const ip of odd) {
  v4Addr.push({ ip, expect: legacyIsIp(ip), kind: "v4-odd-isIp" });
  v4Cidr.push({ cidr: "999.0.0.0/8", ip, expect: legacyCidrContains("999.0.0.0/8", ip), kind: "v4-odd-cidr" });
}

// Prefix omitted = /32; invalid bits.
v4Cidr.push({ cidr: "10.20.30.40", ip: "10.20.30.40", expect: legacyCidrContains("10.20.30.40", "10.20.30.40"), kind: "v4-bare" });
v4Cidr.push({ cidr: "10.20.30.40", ip: "10.20.30.41", expect: legacyCidrContains("10.20.30.40", "10.20.30.41"), kind: "v4-bare" });
for (const bits of [33, -1, 1.5, "foo", ""]) {
  const cidr = `10.0.0.0/${bits}`;
  v4Cidr.push({ cidr, ip: "10.0.0.1", expect: legacyCidrContains(cidr, "10.0.0.1"), kind: "v4-bad-bits" });
}
v4Cidr.push({ cidr: "10.0.0.0/8/extra", ip: "10.0.0.1", expect: legacyCidrContains("10.0.0.0/8/extra", "10.0.0.1"), kind: "v4-extra-slash" });


const nonIps = ["", "example.com", "10.0.0", "10.0.0.1.2", "10.0.0.1/32", " ::1", "localhost", "1.2.3"];
for (const ip of nonIps) {
  v4Addr.push({ ip, expect: legacyIsIp(ip), kind: "v4-non" });
}

const v6Addr = [
  { ip: "2001:db8::1", expect: true },
  { ip: "2001:DB8::1", expect: true },
  { ip: "2001:0db8:0000:0000:0000:0000:0000:0001", expect: true },
  { ip: "::1", expect: true },
  { ip: "::", expect: true },
  { ip: "fe80::1", expect: true },
  { ip: "ff02::1", expect: true },
  { ip: "[2001:db8::1]", expect: true },
  { ip: "[::1]", expect: true },
  { ip: "::ffff:192.0.2.1", expect: true },
  { ip: "2001:db8::1%eth0", expect: false },
  { ip: "fe80::1%lo", expect: false },
  { ip: "fe80::1%1", expect: false },
  { ip: "[fe80::1%eth0]", expect: false },
  { ip: "2001:db8::1%25eth0", expect: false },
  { ip: "2001:db8::/32", expect: false },
  { ip: "2001:db8::1:", expect: false },
  { ip: "2001:db8::1::2", expect: false },
  { ip: "gggg::1", expect: false },
  { ip: "2001:db8:1:2:3:4:5:6:7", expect: false },
  { ip: "", expect: false },
  { ip: "localhost", expect: false },
  { ip: "2001:db8::1 ", expect: false },
];

const v6Cidr = [
  { cidr: "2001:db8::/32", ip: "2001:db8::1", expect: true },
  { cidr: "2001:db8::/32", ip: "2001:db8:0:0::ffff", expect: true },
  { cidr: "2001:db8::/32", ip: "2001:db9::1", expect: false },
  { cidr: "2001:db8::/32", ip: "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", expect: false },
  { cidr: "2001:db8::/33", ip: "2001:db8:8000::1", expect: false },
  { cidr: "2001:db8::/33", ip: "2001:db8:7fff::1", expect: true },
  { cidr: "2001:db8::1/128", ip: "2001:db8::1", expect: true },
  { cidr: "2001:db8::1/128", ip: "2001:db8::2", expect: false },
  { cidr: "2001:db8::1", ip: "2001:db8::1", expect: true },
  { cidr: "2001:db8::1", ip: "2001:db8::2", expect: false },
  { cidr: "::/0", ip: "2001:db8::1", expect: true },
  { cidr: "::/0", ip: "::", expect: true },
  { cidr: "::1/128", ip: "::1", expect: true },
  { cidr: "::1/128", ip: "::2", expect: false },
  { cidr: "fe80::/10", ip: "fe80::1", expect: true },
  { cidr: "fe80::/10", ip: "febf:ffff::1", expect: true },
  { cidr: "fe80::/10", ip: "fec0::1", expect: false },
  { cidr: "ff00::/8", ip: "ff02::1", expect: true },
  { cidr: "::ffff:192.0.2.0/120", ip: "::ffff:192.0.2.15", expect: true },
  { cidr: "::ffff:192.0.2.0/120", ip: "::ffff:192.0.3.1", expect: false },
  { cidr: "::ffff:192.0.2.1/128", ip: "::ffff:c000:201", expect: true },
  { cidr: "2001:db8::/32", ip: "192.0.2.1", expect: false },
  { cidr: "192.0.2.0/24", ip: "2001:db8::1", expect: false },
  { cidr: "2001:db8::/32", ip: "2001:db8::1%eth0", expect: false },
  { cidr: "2001:db8::/32%eth0", ip: "2001:db8::1", expect: false },
  { cidr: "fe80::/10%lo", ip: "fe80::1", expect: false },
  { cidr: "2001:db8::1%eth0/128", ip: "2001:db8::1", expect: false },
  { cidr: "[2001:db8::]/32", ip: "2001:db8::1", expect: true },
  { cidr: "2001:db8::/32", ip: "[2001:db8::1]", expect: true },
  { cidr: "[2001:db8::1]/128", ip: "[2001:db8::1]", expect: true },
  { cidr: "2001:DB8::/32", ip: "2001:db8::1", expect: true },
  { cidr: "2001:db8:aaaa:bbbb::/64", ip: "2001:db8:aaaa:bbbb::1", expect: true },
  { cidr: "2001:db8:aaaa:bbbb::/64", ip: "2001:db8:aaaa:bbbc::1", expect: false },
  { cidr: "2001:db8::/129", ip: "2001:db8::1", expect: false },
  { cidr: "2001:db8::/-1", ip: "2001:db8::1", expect: false },
];

// Prefix-boundary walk: 40 more v6 rows around a /48 and /47.
for (let i = 0; i < 16; i++) {
  const a = "2001:0db8:0001:" + i.toString(16).padStart(4, "0") + "::1";
  v6Cidr.push({ cidr: "2001:db8:1::/48", ip: a, expect: true, kind: "v6-walk-48" });
}
v6Cidr.push({ cidr: "2001:db8:1::/48", ip: "2001:db8:2::1", expect: false, kind: "v6-walk-48" });
v6Cidr.push({ cidr: "2001:db8:1::/48", ip: "2001:db8:0:ffff::1", expect: false, kind: "v6-walk-48" });
// 2001:db8:1::/47 covers 2001:db8:0::/47 and 2001:db8:1::/47 (the low bit of the 47th).
v6Cidr.push({ cidr: "2001:db8:1::/47", ip: "2001:db8:0::1", expect: true, kind: "v6-walk-47" });
v6Cidr.push({ cidr: "2001:db8:1::/47", ip: "2001:db8:1::1", expect: true, kind: "v6-walk-47" });
v6Cidr.push({ cidr: "2001:db8:1::/47", ip: "2001:db8:2::1", expect: false, kind: "v6-walk-47" });
v6Cidr.push({ cidr: "2001:db8:1::/47", ip: "2001:db8:3::1", expect: false, kind: "v6-walk-47" });


const cidrShape = [
  { value: "10.0.0.0/8", expect: true },
  { value: "10.0.0.0/16", expect: true },
  { value: "10.0.0.0/32", expect: true },
  { value: "10.0.0.0/0", expect: true },
  { value: "10.0.0.0/99", expect: true }, // historical regex; cidrContains still rejects
  { value: "10.0.0.0/100", expect: false },
  { value: "10.0.0.0", expect: false },
  { value: "2001:db8::/32", expect: true },
  { value: "2001:db8::/128", expect: true },
  { value: "2001:db8::/0", expect: true },
  { value: "::/0", expect: true },
  { value: "[2001:db8::]/32", expect: true },
  { value: "2001:db8::/129", expect: false },
  { value: "2001:db8::", expect: false },
  { value: "fe80::1%eth0/64", expect: false },
  { value: "2001:db8::/32%eth0", expect: false },
  { value: "", expect: false },
  { value: "example.com/8", expect: false },
];

export const vectors = { v4Addr, v4Cidr, v6Addr, v6Cidr, cidrShape, legacyIsIp, legacyCidrContains };
export function countVectors() {
  return v4Addr.length + v4Cidr.length + v6Addr.length + v6Cidr.length + cidrShape.length;
}
